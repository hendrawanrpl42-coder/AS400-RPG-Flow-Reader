"""RPG III / IV / Hybrid / Full-Free & CL line classifiers and expression helpers."""

import re

from ..config import *  # noqa: F401,F403
from ..utils import _strip_rpg_string_literals, clean_text, clean_val

# ======================================================================
# 2. ANALYZER KODE MATI 4-PASS + PASS 3B (3-TINGKAT & IMPACT READER)
# ======================================================================
def _split_inline_comment(line):
    if "//" not in line:
        return line, ""
    in_q = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "'":
            if in_q and i + 1 < n and line[i + 1] == "'":
                i += 2
                continue
            in_q = not in_q
        elif not in_q and ch == "/" and i + 1 < n and line[i + 1] == "/":
            return line[:i], line[i + 2:]
        i += 1
    return line, ""


def _strip_block_comments_inline(line, in_block, stop_at_line_comment=False):
    if not in_block and "/*" not in line:
        return line, False, False
    out = []
    i = 0
    n = len(line)
    in_q = False
    had_bc = in_block
    while i < n:
        if in_block:
            if line[i:i + 2] == "*/":
                in_block = False
                i += 2
            else:
                i += 1
        else:
            ch = line[i]
            if ch == "'":
                if in_q and i + 1 < n and line[i + 1] == "'":
                    out.append("''")
                    i += 2
                    continue
                in_q = not in_q
                out.append(ch)
                i += 1
            elif stop_at_line_comment and not in_q and line[i:i + 2] == "//":
                out.append(line[i:])
                break
            elif not in_q and line[i:i + 2] == "/*":
                in_block = True
                had_bc = True
                i += 2
            else:
                out.append(ch)
                i += 1
    return "".join(out), in_block, had_bc


def _split_free_statements(code_clean):
    parts = []
    in_q = False
    start = 0
    for i, ch in enumerate(code_clean):
        if ch == "'":
            in_q = not in_q
        elif ch == ";" and not in_q:
            parts.append((code_clean[start:i].strip(), True))
            start = i + 1
    rem = code_clean[start:].strip()
    if rem:
        parts.append((rem, False))
    return parts


RE_COL1_FREE_DECL_HINT = re.compile(
    rf"^(?:CTL-OPT|DCL-F|DCL-S|DCL-C|DCL-DS|END-DS|DCL-PR|END-PR|DCL-PI|END-PI|DCL-PROC|END-PROC){IBMI_B_R}",
    re.IGNORECASE,
)


def _is_free_directive_col1(raw):
    """
    Mendeteksi direktif **FREE di awal baris (Kolom 1, atau setelah 1 spasi/byte atribut warna SEU).
    Komentar fixed-format di kolom 6/7 ('     **FREE' / '      **FREE') TIDAK dihitung sebagai direktif **FREE.
    """
    if not raw:
        return False
    stripped = raw.lstrip(" \t")
    lead_ws = len(raw) - len(stripped)
    if lead_ws > 1 or len(stripped) < 6:
        return False
    if stripped[:6].upper() != "**FREE":
        return False
    return stripped[6:].strip() == ""


def _detect_implicit_col1_full_free(raw_lines):
    """
    Mendeteksi source Full-Free (**FREE) yang ditulis mulai kolom 1..6 meskipun baris **FREE
    terpotong/hilang (mis. pada /COPY member full-free atau copy-paste).
    """
    col1_free_hits = 0
    fixed_spec_hits = 0
    for _, raw in raw_lines[:250]:
        s = clean_text(raw)
        if not s.strip():
            continue
        if _is_free_directive_col1(s):
            return True
        st = s.lstrip(" \t")
        lead = len(s) - len(st)
        if lead < 6 and RE_COL1_FREE_DECL_HINT.match(st):
            col1_free_hits += 1
        elif len(s) >= 25 and s[5].upper() in ("H", "F", "D", "C", "P"):
            if s[6] == "*":
                continue
            if s[5].upper() == "D" and s[23:25].strip().upper() in ("DS", "S", "C", "PI", "PR"):
                fixed_spec_hits += 1
            elif s[5].upper() == "C" and s[25:35].strip().upper().split("(")[0] in ALL_KNOWN_FIXED_C_OPS:
                fixed_spec_hits += 1
            elif s[5].upper() == "F" and s[6:16].strip() and not st.upper().startswith("DCL-"):
                fixed_spec_hits += 1
    return col1_free_hits >= 1 and fixed_spec_hits == 0


def _looks_like_non_free_mod_remark_prefix(raw_eff):
    """
    True hanya jika kolom 1-5 berisi tag remark modif SEU (mis. '50407h', 'A01  ') pada kode /FREE
    klasik (kolom 7+), BUKAN kode Full-Free yang dimulai dari kolom 1 (seperti 'dcl-s', 'if x', 'for i').
    """
    if len(raw_eff) <= 6 or raw_eff[5] != " ":
        return False
    pref5 = raw_eff[:5]
    if not pref5.strip():
        return False
    full_up = raw_eff.lstrip().upper()
    if RE_FREE_LEADING_KW.match(full_up):
        return False
    if any(ch in pref5 for ch in ("'", "(", ")", "=", ";", "*", "+", "-", "/", ".", "%")) and not re.match(r"^[A-Z0-9#@$_]+$", pref5.strip(), re.I):
        return False
    # Kode RPG Free kolom 1 sering berupa 'var = ...;' atau 'proc(...);' atau 'ds.sub = ...;'
    if re.match(r"^\s*[A-Z#@$][A-Z0-9#@$_.]*\s*(?:=|\+=|-=|\*=|/=|\()", full_up):
        return False
    return True


def _detect_is_rpg3_source(raw_lines):
    rpg4_hits = 0
    rpg3_hits = 0
    for _, raw in raw_lines:
        st = raw.strip().upper()
        if _is_free_directive_col1(raw) or st in ("/FREE", "/END-FREE"):
            return False
        if len(raw) >= 7 and raw[6] == "*":
            continue
        if len(raw) >= 6:
            ch6 = raw[5].upper()
            if ch6 in ("D", "P"):
                rpg4_hits += 3
            elif ch6 in ("E", "L"):
                rpg3_hits += 2
            elif ch6 == "F" and len(raw) >= 22:
                padded_f = raw[:80].ljust(80)
                if padded_f[14].upper() in ("I", "O", "U", "C") and padded_f[18].upper() in ("F", "E") and padded_f[21].upper() not in ("E", "F"):
                    rpg3_hits += 2
                elif padded_f[16].upper() in ("I", "O", "U", "C") and padded_f[21].upper() in ("F", "E"):
                    rpg4_hits += 2
            elif ch6 == "C":
                padded = raw[:80].ljust(80)
                op4 = padded[25:35].strip().upper()
                op4_base = op4.split("(")[0].strip()
                op3 = padded[27:32].strip().upper()
                if op4_base in ("EVAL", "EVALR", "IF", "DOW", "DOU", "FOR", "ELSEIF", "SELECT", "MONITOR", "CALLP", "EXSR"):
                    if op4_base not in ("IF", "DO", "EXSR") or padded[25:27].strip():
                        rpg4_hits += 2
                if op3 in ("SELEC", "Z-ADD", "Z-SUB", "IFEQ", "IFNE", "IFGT", "IFLT", "IFGE", "IFLE",
                           "DOWEQ", "DOWNE", "DOUEQ", "DOUNE", "CASEQ", "ENDCS", "BEGSR", "ENDSR", "MOVE", "MOVEL",
                           "UPDAT", "DELET", "EXCPT", "REDPE", "UNLCK", "COMIT", "XFOOT", "DEFN"):
                    if op4_base not in ALL_KNOWN_FIXED_C_OPS and (padded[25:27].strip() or padded[32:35].strip()):
                        rpg3_hits += 3
                    elif op3 == "SELEC":
                        rpg3_hits += 4
    return rpg3_hits > rpg4_hits


def _is_ctdata_marker(raw):
    """
    Sesuai spesifikasi IBM i, Compile-Time Data (**CTDATA) WAJIB dimulai di Kolom 1 (posisi 0).
    Mencegah false positive dari baris pembatas komentar (seperti ********** atau '     **').
    """
    if len(raw) < 2 or raw[:2] != "**":
        return False
    if _is_free_directive_col1(raw):
        return False
    if len(raw) == 2 or raw[2].isspace():
        return True
    first_tok = raw[2:].upper().strip().split()[0]
    return first_tok in ("CTDATA", "ALTSEQ", "FTRANS") or first_tok.startswith("CTDATA")


def _is_fixed_comment(raw_eff):
    """
    Validasi komentar Fixed Format RPG:
    - Kolom 6 == '*' -> komentar standar RPG III / IV.
    - Kolom 7 == '*' -> komentar spesifikasi RPG IV / remark modif.
    """
    if len(raw_eff) >= 6 and raw_eff[5] == "*":
        return True
    if len(raw_eff) >= 7 and raw_eff[6] == "*":
        return True
    return False


RE_QUAL_IDENT_SCAN = re.compile(rf"{IBMI_B_L}({IBMI_IDENT}(?:\.{IBMI_IDENT})+){IBMI_B_R}")


RE_TYPED_RPG_LITERAL = re.compile(r"(?<![A-Z0-9#@$_])[XDTZUGP]'(?:''|[^'])*'")
RE_PCT_BIF = re.compile(r"%[A-Z0-9_]+")
RE_STAR_FIG = re.compile(r"\*[A-Z0-9_]+")
RE_IND_COL_TOKEN = re.compile(r"(LR|RT|H[1-9]|U[1-8]|L[1-9]|O[A-GVF]|[0-9]{2})")


def _extract_identifiers(expr_up):
    """
    Ekstrak token identifier RPG (bukan literal, bukan %BIF, bukan *figurative, bukan keyword).
    Untuk nama QUALIFIED seperti 'DSIN.USID', menyertakan nama lengkap 'DSIN.USID' sekaligus
    komponennya ('DSIN', 'USID') agar Where-Used presisi untuk pencarian qualified maupun nama pendek.
    """
    if not expr_up:
        return []
    cleaned = RE_TYPED_RPG_LITERAL.sub(" ", expr_up) if "'" in expr_up else expr_up
    cleaned = _strip_rpg_string_literals(cleaned)
    if "%" in cleaned:
        cleaned = RE_PCT_BIF.sub(" ", cleaned)
    if "*" in cleaned:
        cleaned = RE_STAR_FIG.sub(" ", cleaned)
    out = []
    if "." in cleaned:
        for m_q in RE_QUAL_IDENT_SCAN.finditer(cleaned):
            out.append(m_q.group(1))
    for m in RE_IDENT_SCAN.finditer(cleaned):
        tok = m.group(1)
        if tok not in RPG_KEYWORDS_NON_VAR:
            out.append(tok)
    return out


def _extract_indicators_from_col(ind_str):
    """Ekstrak nomor indikator 01-99 / LR / RT / H1-H9 / U1-U8 / L1-L9 / OA-OG / OV dari kolom indikator Fixed-Format."""
    if not ind_str:
        return []
    return [f"*IN{m.group(1)}" for m in RE_IND_COL_TOKEN.finditer(ind_str.upper())]


def _parse_fixed_c_line_full(raw, prefer_rpg3=False):
    code_only, _ = _split_inline_comment(raw)
    padded = code_only[:80].ljust(80)

    if len(padded) >= 7 and padded[6] in ("/", "+"):
        after6 = padded[6:].strip().upper()
        if re.match(r"^/\s*EXEC\b", after6):
            return {
                "has_ind": False, "cond_inds": [], "res_inds": [],
                "f1": "", "op": "SQL_OPEN", "f2": "", "res": "", "ext_f2": after6,
            }
        if re.match(r"^/\s*END-EXEC\b", after6):
            return {
                "has_ind": False, "cond_inds": [], "res_inds": [],
                "f1": "", "op": "SQL_CLOSE", "f2": "", "res": "", "ext_f2": after6,
            }
        if padded[6] == "+":
            return {
                "has_ind": False, "cond_inds": [], "res_inds": [],
                "f1": "", "op": "SQL_CONT", "f2": "", "res": "", "ext_f2": after6,
            }

    op4_raw = padded[25:35].strip().upper()
    op4_base = op4_raw.split("(")[0].strip()
    op3_raw = padded[27:32].strip().upper()
    op3_base = op3_raw.split("(")[0].strip()

    use_rpg3 = False
    if prefer_rpg3 and op3_base in ALL_KNOWN_FIXED_C_OPS:
        use_rpg3 = True
    elif op4_base not in ALL_KNOWN_FIXED_C_OPS and op3_base in ALL_KNOWN_FIXED_C_OPS:
        use_rpg3 = True

    if use_rpg3:
        ind_area = padded[8:17].strip()
        f1 = padded[17:27].strip().upper()
        op = op3_base
        f2 = padded[32:42].strip().upper()
        res = padded[42:48].strip().upper()
        ext_f2 = padded[32:80].strip().upper()
        res_ind_area = padded[53:59]
    else:
        ind_area = padded[8:11].strip()
        f1 = padded[11:25].strip().upper()
        op = op4_base
        f2 = padded[35:49].strip().upper()
        res = padded[49:63].strip().upper()
        ext_f2 = padded[35:80].strip().upper()
        res_ind_area = padded[70:76]

    return {
        "has_ind": bool(ind_area),
        "cond_inds": _extract_indicators_from_col(ind_area),
        "res_inds": _extract_indicators_from_col(res_ind_area),
        "f1": f1,
        "op": op,
        "f2": f2,
        "res": res,
        "ext_f2": ext_f2,
    }


def _split_first_rpg_arg(args_str):
    """
    Memisahkan argumen pertama (search key) dari sisa argumen pada perintah Free-format I/O
    seperti CHAIN, SETLL, SETGT, READE, READPE, DELETE.
    Mendukung:
    - Key berkurung bersarang: (%trim(k1) : k2) MYLF
    - %KDS / BIF dengan spasi: %kds(myKey : 2) MYLF
    - String literal berspasi: 'A B' MYLF
    - Token tunggal: myKey MYLF atau *LOVAL MYLF
    Returns: (first_arg, rest_str, is_composite_key)
    """
    s = (args_str or "").strip()
    if not s:
        return "", "", False
    n = len(s)
    i = 0
    if s[0] == "(":
        depth = 0
        in_q = False
        while i < n:
            ch = s[i]
            if ch == "'":
                in_q = not in_q
            elif not in_q:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
            i += 1
        return s[:i].strip(), s[i:].strip(), True

    if s[0] == "'":
        i = 1
        while i < n:
            if s[i] == "'":
                if i + 1 < n and s[i + 1] == "'":
                    i += 2
                    continue
                i += 1
                break
            i += 1
        return s[:i].strip(), s[i:].strip(), True

    # Token biasa atau BIF(%kds(...), %trim(...)) atau ARR(idx)
    depth = 0
    in_q = False
    has_paren = False
    while i < n:
        ch = s[i]
        if ch == "'":
            in_q = not in_q
        elif not in_q:
            if ch == "(":
                depth += 1
                has_paren = True
            elif ch == ")" and depth > 0:
                depth -= 1
            elif ch.isspace() and depth == 0:
                # Cek jika spasi langsung diikuti '(' milik BIF? Tidak umum, stop di spasi
                break
        i += 1
    return s[:i].strip(), s[i:].strip(), has_paren


def _extract_sql_from_tables(sql_no_str):
    """
    Ekstrak seluruh nama tabel dari klausa FROM dan JOIN, termasuk join koma klasik:
    SELECT ... FROM LIB/PF01 A, PF02 B JOIN PF03 C ON ... WHERE ...
    Mengabaikan CTE (WITH cte AS ...), FETCH ... FROM cursor, EXTRACT(... FROM col), TRIM(... FROM col), SUBSTRING(... FROM n).
    """
    tables = []
    cte_names = set()
    for m_cte in re.finditer(rf"(?:\bWITH|,)\s*({IBMI_IDENT})\s*(?:\([^)]*\))?\s+AS\s*\(", sql_no_str):
        cte_names.add(m_cte.group(1).upper())

    skip_names = {"SYSIBM", "DUAL", "TABLE", "FINAL", "NEW", "OLD", "SELECT", "LATERAL"} | cte_names

    # 1. Semua klausa JOIN tbl
    for m_j in re.finditer(rf"\bJOIN\s+(?:{IBMI_IDENT}[/.])?({IBMI_IDENT}){IBMI_B_R}", sql_no_str):
        tbl = m_j.group(1)
        if tbl not in skip_names:
            tables.append(tbl)

    # 2. Semua klausa FROM ... (hingga keyword penghenti klausa)
    stop_kw = (
        r"(?:\b(?:WHERE|GROUP|ORDER|HAVING|FETCH|FOR|UNION|EXCEPT|INTERSECT|"
        r"OPTIMIZE|WITH|INTO|SET|VALUES|ON|USING|INNER|LEFT|RIGHT|FULL|CROSS|JOIN|LIMIT|OFFSET)\b|[;)]|$)"
    )
    for m_f in re.finditer(rf"\bFROM\s+(.*?)(?={stop_kw})", sql_no_str):
        prefix_ctx = sql_no_str[:m_f.start()]
        # Abaikan FETCH ... FROM cursor atau EXTRACT(... FROM col) / TRIM(... FROM col) / SUBSTRING(... FROM pos)
        if re.search(r"\bFETCH\b(?![^;]*\bSELECT\b)[^;]*$", prefix_ctx):
            continue
        if re.search(r"\b(?:EXTRACT|TRIM|SUBSTRING|POSITION)\s*\([^)]*$", prefix_ctx):
            continue
        seg = m_f.group(1).strip()
        if not seg or seg.startswith("("):
            continue
        # Pecah berdasarkan koma di luar tanda kurung (untuk 'FROM PF01 A, LIB/PF02 B')
        parts = []
        depth = 0
        start = 0
        for idx_c, ch in enumerate(seg):
            if ch == "(":
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append(seg[start:idx_c].strip())
                start = idx_c + 1
        parts.append(seg[start:].strip())

        for part in parts:
            if not part or part.startswith("("):
                continue
            m_t = re.match(rf"^(?:{IBMI_IDENT}[/.])?({IBMI_IDENT}){IBMI_B_R}", part)
            if m_t:
                tbl = m_t.group(1)
                if tbl not in skip_names:
                    tables.append(tbl)

    return list(dict.fromkeys(tables))


def _split_assignment_lhs_rhs(expr_up):
    """
    Pisahkan ekspresi assignment RPG menjadi (lhs, op_assign, rhs).
    Mendukung '=', '+=', '-=', '*=', '/='. Mengabaikan '==', '<=', '>=', '<>', '!=' di dalam tanda kurung/kutipan.
    """
    if "=" not in expr_up:
        return "", "", expr_up
    in_q = False
    depth = 0
    i = 0
    n = len(expr_up)
    while i < n:
        ch = expr_up[i]
        if ch == "'":
            in_q = not in_q
            i += 1
            continue
        if not in_q:
            if ch == "(":
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
            elif depth == 0:
                two = expr_up[i:i + 2]
                if two in ("+=", "-=", "*=", "/="):
                    return expr_up[:i].strip(), two, expr_up[i + 2:].strip()
                if two in ("==", "<=", ">=", "<>", "!="):
                    i += 2
                    continue
                if ch == "=":
                    return expr_up[:i].strip(), "=", expr_up[i + 1:].strip()
        i += 1
    return "", "", expr_up


def _extract_lhs_write_and_read(lhs_up):
    """
    Dari LHS seperti 'ARR(IDX)', '%SUBST(STR:POS:LEN)', '%SUBARR(ARR:IDX:LEN)', 'DS(I).SUB', atau '*IN90':
    - Target utama masuk writes, sedangkan indeks/argumen dalam tanda kurung masuk reads.
    """
    writes = []
    reads = []
    if not lhs_up:
        return writes, reads
    s = lhs_up.strip()

    # Kasus *INxx = *ON / *OFF
    m_in = re.match(r"^(\*IN[0-9]{2})\b", s)
    if m_in:
        writes.append(m_in.group(1))
        return writes, reads

    # Kasus %SUBST(VAR : POS : LEN) / %SUBARR(ARR : POS : LEN) = ...
    m_sub = re.match(r"^%(?:SUBST|SCANRPL|SUBARR)\s*\((.*)\)$", s)
    if m_sub:
        inner = m_sub.group(1)
        parts = []
        depth_p = 0
        in_q_p = False
        st_p = 0
        for idx_ch, ch in enumerate(inner):
            if ch == "'":
                in_q_p = not in_q_p
            elif not in_q_p:
                if ch == "(":
                    depth_p += 1
                elif ch == ")" and depth_p > 0:
                    depth_p -= 1
                elif ch == ":" and depth_p == 0:
                    parts.append(inner[st_p:idx_ch])
                    st_p = idx_ch + 1
        parts.append(inner[st_p:])
        if parts:
            t_ids = _extract_identifiers(parts[0])
            if t_ids:
                writes.append(t_ids[0])
                reads.extend(t_ids[1:])
        for p in parts[1:]:
            reads.extend(_extract_identifiers(p))
        return writes, reads

    # Kasus ARR(IDX).SUB atau DS(I).SUB(J).FLD atau VAR
    if "(" in s:
        head_parts = []
        in_p_parts = []
        depth = 0
        in_q = False
        for ch in s:
            if ch == "'":
                in_q = not in_q
                if depth > 0:
                    in_p_parts.append(ch)
                else:
                    head_parts.append(ch)
            elif not in_q and ch == "(":
                depth += 1
                in_p_parts.append(" ")
            elif not in_q and ch == ")" and depth > 0:
                depth -= 1
                if depth == 0:
                    in_p_parts.append(" ")
            elif depth > 0:
                in_p_parts.append(ch)
            else:
                head_parts.append(ch)
        writes.extend(_extract_identifiers("".join(head_parts)))
        reads.extend(_extract_identifiers("".join(in_p_parts)))
    else:
        writes.extend(_extract_identifiers(s))
    return writes, reads


def _is_static_false_expr(expr_up):
    s = re.sub(r"\s+", " ", (expr_up or "").strip().upper())
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        balanced = True
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    balanced = False
                    break
        if balanced:
            s = s[1:-1].strip()
        else:
            break

    if s in ("*OFF", "'0'", "0"):
        return True
    if re.match(r"^\*OFF\s*=\s*\*ON$", s) or re.match(r"^\*ON\s*=\s*\*OFF$", s):
        return True

    m_num = re.match(r"^(\d+)\s*=\s*(\d+)$", s)
    if m_num and int(m_num.group(1)) != int(m_num.group(2)):
        return True

    m_num_ne = re.match(r"^(\d+)\s*(?:<>|!=)\s*(\d+)$", s)
    if m_num_ne and int(m_num_ne.group(1)) == int(m_num_ne.group(2)):
        return True

    m_str = re.match(r"^'([^']*)'\s*=\s*'([^']*)'$", s)
    if m_str and m_str.group(1).rstrip() != m_str.group(2).rstrip():
        return True

    m_str_ne = re.match(r"^'([^']*)'\s*(?:<>|!=)\s*'([^']*)'$", s)
    if m_str_ne and m_str_ne.group(1).rstrip() == m_str_ne.group(2).rstrip():
        return True

    return False


def _is_fixed_static_false(op, f1, f2, ext_f2):
    if op in ("IF", "DOW"):
        return _is_static_false_expr(ext_f2)
    if op in ("IFEQ", "DOWEQ"):
        return _is_static_false_expr(f"{f1} = {f2}")
    if op in ("IFNE", "DOWNE"):
        return _is_static_false_expr(f"{f1} <> {f2}")
    return False


def _classify_free_statement(stmt_up):
    s = stmt_up.strip()
    if not s:
        return {"role": "NORMAL", "kind": "", "op": ""}

    if re.match(rf"^EXEC\s+SQL{IBMI_B_R}", s):
        return {"role": "NORMAL", "kind": "", "op": "SQL"}

    m_proc = re.match(rf"^DCL-PROC\s+({IBMI_IDENT}){IBMI_B_R}(.*)$", s)
    if m_proc:
        return {
            "role": "OPEN", "kind": "PROC", "op": "DCL-PROC",
            "name": m_proc.group(1),
            "is_export": bool(re.search(rf"{IBMI_B_L}EXPORT{IBMI_B_R}", m_proc.group(2))),
        }
    if re.match(rf"^END-PROC{IBMI_B_R}", s):
        return {"role": "CLOSE", "kind": "PROC", "op": "END-PROC"}
    if re.match(rf"^ON-EXIT{IBMI_B_R}", s):
        return {"role": "MID", "kind": "PROC", "op": "ON-EXIT"}

    if re.match(rf"^DCL-DS{IBMI_B_R}", s):
        self_close = bool(re.search(rf"{IBMI_B_L}(?:LIKEDS|LIKEREC|END-DS){IBMI_B_R}", s))
        if not self_close:
            return {"role": "OPEN", "kind": "DS", "op": "DCL-DS"}
        return {"role": "NORMAL", "kind": "", "op": "DCL-DS"}
    if re.match(rf"^END-DS{IBMI_B_R}", s):
        return {"role": "CLOSE", "kind": "DS", "op": "END-DS"}

    if re.match(rf"^DCL-PI{IBMI_B_R}", s):
        if not re.search(rf"{IBMI_B_L}END-PI{IBMI_B_R}", s):
            return {"role": "OPEN", "kind": "PI", "op": "DCL-PI"}
        return {"role": "NORMAL", "kind": "", "op": "DCL-PI"}
    if re.match(rf"^END-PI{IBMI_B_R}", s):
        return {"role": "CLOSE", "kind": "PI", "op": "END-PI"}

    if re.match(rf"^DCL-PR{IBMI_B_R}", s):
        if not re.search(rf"{IBMI_B_L}END-PR{IBMI_B_R}", s):
            return {"role": "OPEN", "kind": "PR", "op": "DCL-PR"}
        return {"role": "NORMAL", "kind": "", "op": "DCL-PR"}
    if re.match(rf"^END-PR{IBMI_B_R}", s):
        return {"role": "CLOSE", "kind": "PR", "op": "END-PR"}

    m_sr = re.match(rf"^BEGSR\s+({IBMI_IDENT}|\*INZSR|\*PSSR){IBMI_B_R}", s)
    if m_sr:
        return {"role": "OPEN", "kind": "SR", "op": "BEGSR", "name": m_sr.group(1)}
    if re.match(rf"^ENDSR{IBMI_B_R}", s):
        return {"role": "CLOSE", "kind": "SR", "op": "ENDSR"}

    m_if = re.match(rf"^IF{IBMI_B_R}(.*)$", s)
    if m_if:
        return {
            "role": "OPEN", "kind": "IF", "op": "IF",
            "is_static_false": _is_static_false_expr(m_if.group(1)),
        }
    if re.match(rf"^ELSEIF{IBMI_B_R}", s):
        return {"role": "MID", "kind": "IF", "op": "ELSEIF"}
    if re.match(rf"^ELSE{IBMI_B_R}", s):
        return {"role": "MID", "kind": "IF", "op": "ELSE"}
    if re.match(rf"^ENDIF{IBMI_B_R}", s):
        return {"role": "CLOSE", "kind": "IF", "op": "ENDIF"}

    m_dow = re.match(rf"^DOW{IBMI_B_R}(.*)$", s)
    if m_dow:
        return {
            "role": "OPEN", "kind": "DO", "op": "DOW",
            "is_static_false": _is_static_false_expr(m_dow.group(1)),
        }
    if re.match(rf"^DOU{IBMI_B_R}", s):
        return {"role": "OPEN", "kind": "DO", "op": "DOU"}
    if re.match(rf"^ENDDO{IBMI_B_R}", s):
        return {"role": "CLOSE", "kind": "DO", "op": "ENDDO"}

    if re.match(rf"^FOR-EACH{IBMI_B_R}", s):
        return {"role": "OPEN", "kind": "FOR", "op": "FOR-EACH"}
    if re.match(rf"^FOR{IBMI_B_R}", s):
        return {"role": "OPEN", "kind": "FOR", "op": "FOR"}
    if re.match(rf"^ENDFOR{IBMI_B_R}", s):
        return {"role": "CLOSE", "kind": "FOR", "op": "ENDFOR"}

    if re.match(rf"^SELECT{IBMI_B_R}", s):
        return {"role": "OPEN", "kind": "SELECT", "op": "SELECT"}
    if re.match(rf"^(?:WHEN|WHEN-IS|WHEN-IN|OTHER){IBMI_B_R}", s):
        return {"role": "MID", "kind": "SELECT", "op": s.split()[0]}
    if re.match(rf"^ENDSL{IBMI_B_R}", s):
        return {"role": "CLOSE", "kind": "SELECT", "op": "ENDSL"}

    if re.match(rf"^MONITOR{IBMI_B_R}", s):
        return {"role": "OPEN", "kind": "MONITOR", "op": "MONITOR"}
    if re.match(rf"^(?:ON-ERROR|ON-EXCP){IBMI_B_R}", s):
        return {"role": "MID", "kind": "MONITOR", "op": s.split()[0]}
    if re.match(rf"^ENDMON{IBMI_B_R}", s):
        return {"role": "CLOSE", "kind": "MONITOR", "op": "ENDMON"}

    m_exsr = re.match(rf"^EXSR\s+({IBMI_IDENT}|\*INZSR|\*PSSR){IBMI_B_R}", s)
    if m_exsr:
        return {"role": "NORMAL", "kind": "", "op": "EXSR", "calls_sr": m_exsr.group(1)}

    m_jmp = re.match(rf"^(RETURN|LEAVE|LEAVESR|ITER){IBMI_B_R}", s)
    if m_jmp:
        return {"role": "NORMAL", "kind": "", "op": m_jmp.group(1), "is_uncond_jump": True}

    return {"role": "NORMAL", "kind": "", "op": ""}


def _extract_fixed_spec_and_body(rec):
    raw = rec["raw"]
    spec = rec["spec"]
    if len(raw) <= 5:
        return spec, raw.strip()

    if spec == "C":
        if rec["op"] in ("SQL_OPEN", "SQL_CLOSE"):
            return "C/", raw[7:].lstrip().rstrip()
        if rec["op"] == "SQL_CONT":
            return "C+", raw[7:].lstrip().rstrip()
        return "C", raw[6:].lstrip().rstrip()

    if spec == "P" and rec["role"] in ("OPEN", "CLOSE"):
        return "P", raw[6:].lstrip().rstrip()

    return spec, raw[6:].rstrip()


def _compact_block_label(rec, body):
    if rec["kind"] == "SR" and rec["name"]:
        return rec["name"]
    if rec["kind"] == "PROC" and rec["name"]:
        return rec["name"]
    txt = re.sub(r"\s+", " ", (body or rec["raw"]).strip())
    return txt[:72] + ("…" if len(txt) > 72 else "")


def _apply_rpg_prefix(col_name, prefix_str, prefix_replace_len):
    if not prefix_str:
        return col_name
    if prefix_replace_len > 0:
        return (prefix_str + col_name[prefix_replace_len:]).upper()
    return (prefix_str + col_name).upper()


def _parse_file_keywords(kw_up):
    """Ekstrak EXTFILE, EXTDESC, RENAME, PREFIX, INFDS, INDDS, INFSR dari keyword F-spec / DCL-F."""
    info = {
        "extfile_lib": "",
        "extfile_obj": "",
        "extfile_dynamic": False,
        "renames": [],
        "prefix": "",
        "prefix_len": 0,
        "infds": [],
        "indds": [],
        "infsr": [],
    }
    if not kw_up:
        return info

    m_ext = re.search(rf"{IBMI_B_L}EXTFILE\s*\(\s*([^)]+)\s*\)", kw_up)
    if m_ext:
        arg = m_ext.group(1).strip()
        if arg.startswith("'") and arg.endswith("'"):
            inner = arg[1:-1].strip().upper()
            if "/" in inner:
                lb, ob = inner.split("/", 1)
                info["extfile_lib"] = lb.strip()
                info["extfile_obj"] = ob.strip()
            else:
                info["extfile_obj"] = inner
        elif arg.upper() == "*EXTDESC":
            m_desc = re.search(rf"{IBMI_B_L}EXTDESC\s*\(\s*'([^']+)'\s*\)", kw_up)
            if m_desc:
                inner = m_desc.group(1).strip().upper()
                if "/" in inner:
                    lb, ob = inner.split("/", 1)
                    info["extfile_lib"] = lb.strip()
                    info["extfile_obj"] = ob.strip()
                else:
                    info["extfile_obj"] = inner
        else:
            info["extfile_dynamic"] = True

    if not info["extfile_obj"]:
        m_desc2 = re.search(rf"{IBMI_B_L}EXTDESC\s*\(\s*'([^']+)'\s*\)", kw_up)
        if m_desc2:
            inner = m_desc2.group(1).strip().upper()
            if "/" in inner:
                lb, ob = inner.split("/", 1)
                info["extfile_lib"] = lb.strip()
                info["extfile_obj"] = ob.strip()
            else:
                info["extfile_obj"] = inner

    for m_ren in re.finditer(rf"{IBMI_B_L}RENAME\s*\(\s*({IBMI_IDENT})\s*:\s*({IBMI_IDENT})\s*\)", kw_up):
        info["renames"].append(m_ren.group(2).upper())

    m_pre = re.search(rf"{IBMI_B_L}PREFIX\s*\(\s*'?([A-Z0-9#@$_.]*)'?(?:\s*:\s*(\d+))?\s*\)", kw_up)
    if m_pre:
        info["prefix"] = m_pre.group(1).upper()
        info["prefix_len"] = int(m_pre.group(2)) if m_pre.group(2) else 0

    for m_inf in re.finditer(rf"{IBMI_B_L}INFDS\s*\(\s*({IBMI_IDENT})\s*\)", kw_up):
        info["infds"].append(m_inf.group(1).upper())
    for m_ind in re.finditer(rf"{IBMI_B_L}INDDS\s*\(\s*({IBMI_IDENT})\s*\)", kw_up):
        info["indds"].append(m_ind.group(1).upper())
    for m_sr in re.finditer(rf"{IBMI_B_L}INFSR\s*\(\s*({IBMI_IDENT}|\*PSSR)\s*\)", kw_up):
        info["infsr"].append(m_sr.group(1).upper())

    return info



CL_BLOCK_OPEN_CMDS = {"DO", "DOWHILE", "DOUNTIL", "DOFOR"}
CL_FILE_READ_CMDS = {"RCVF", "OVRDBF", "OPNQRYF", "RTVMBRD", "DSPFD", "DSPFFD"}
CL_FILE_WRITE_CMDS = {"SNDF", "SNDRCVF", "CPYF", "CRTPF", "CRTDUPOBJ"}
CL_FILE_DEL_CMDS = {"CLRPFM", "DLTF"}
CL_KEYWORDS_NON_VAR = {
    "PGM", "ENDPGM", "DCL", "DCLF", "CHGVAR", "IF", "THEN", "ELSE", "CMD", "COND",
    "DO", "DOWHILE", "DOUNTIL", "DOFOR", "ENDDO", "SELECT", "WHEN", "OTHERWISE", "ENDSELECT",
    "SUBR", "ENDSUBR", "CALLSUBR", "RTNSUBR", "LEAVE", "ITERATE", "GOTO", "CMDLBL", "RETURN",
    "CALL", "CALLPRC", "PRC", "PARM", "RTNVAL", "MONMSG", "MSGID", "EXEC", "CMPDTA",
    "OVRDBF", "DLTOVR", "OPNQRYF", "CLOF", "RCVF", "SNDF", "SNDRCVF", "CPYF", "CLRPFM",
    "DLTF", "CRTPF", "CRTDTAARA", "RTVDTAARA", "CHGDTAARA", "RTVJOBA", "RTVSYSVAL", "RTVNETA",
    "RTVMBRD", "SNDPGMMSG", "SNDUSRMSG", "SBMJOB", "ADDLIBLE", "RMVLIBLE", "CHGCURLIB",
    "RUNSQL", "RUNSQLSTM", "STRQMQRY", "QCMDEXC", "VAR", "TYPE", "LEN", "VALUE", "FILE",
    "TOFILE", "FROMFILE", "RCDFMT", "OPNID", "DTAARA", "RTNVAR", "MBR", "SHARE", "SQL",
    "EQ", "NE", "GT", "LT", "GE", "LE", "AND", "OR", "NOT", "CAT", "BCAT", "TCAT",
}


RE_CL_SRCPF_NAME = re.compile(r"^(?:Q|AR|EQ|USR|DEV|PRD|SK|RP)?CL(?:LE|P)?SRC\d*$")


def _detect_is_cl_source(raw_lines, src_id="", obj_attr=""):
    """Mendeteksi apakah source merupakan program CL / CLLE."""
    attr_up = clean_val(obj_attr)
    if attr_up in ("CLP", "CLLE", "CLP38", "CL"):
        return True
    if src_id:
        m_sf = re.search(r"/([^/(]+)\(", str(src_id).upper())
        sf_nm = m_sf.group(1) if m_sf else ""
        if sf_nm and RE_CL_SRCPF_NAME.match(sf_nm):
            return True

    cl_score = 0
    rpg_score = 0
    in_bc = False
    for _, raw in raw_lines[:200]:
        s = clean_text(raw)
        if not s.strip():
            continue
        if _is_free_directive_col1(s):
            return False
        if s.lstrip().startswith("//"):
            rpg_score += 1
            continue
        s_clean, in_bc, _ = _strip_block_comments_inline(s, in_bc, stop_at_line_comment=True)
        up = s_clean.strip().upper()
        if not up:
            continue
        if up in ("/FREE", "/END-FREE") or re.match(rf"^(?:DCL-S|DCL-DS|DCL-F|DCL-PROC|CTL-OPT|BEGSR|EXSR){IBMI_B_R}", up):
            rpg_score += 5
            continue
        if len(s) >= 7 and s[5].upper() in ("H", "F", "D", "C", "P") and s[6] == "*":
            rpg_score += 1
            continue
        if len(s) >= 26 and s[5].upper() in ("F", "D", "C") and s[6] == " ":
            if s[5].upper() == "C":
                op_c = s[25:35].strip().upper().split("(")[0]
                if op_c in ("EVAL", "EXSR", "BEGSR", "ENDSR", "CHAIN", "READ", "IFEQ", "DOWEQ", "Z-ADD", "MOVE", "MOVEL"):
                    rpg_score += 4
            elif s[5].upper() == "D" and s[23:25].strip().upper() in ("DS", "S", "PI", "PR"):
                rpg_score += 4
        up_nolbl = re.sub(rf"^{IBMI_IDENT}\s*:\s*", "", up)
        if re.match(rf"^(?:PGM|ENDPGM){IBMI_B_R}", up_nolbl):
            cl_score += 4
        elif re.match(rf"^(?:DCL\s+VAR|DCLF\s+FILE|CHGVAR\s+VAR|MONMSG\s+MSGID|OVRDBF\s+FILE|DLTOVR\s+FILE|OPNQRYF\s+FILE|CALL\s+PGM|CALLPRC\s+PRC|CALLSUBR\s+SUBR|SUBR\s+SUBR|ENDSUBR|SNDPGMMSG|RTVDTAARA|CHGDTAARA|RTVJOBA|SBMJOB){IBMI_B_R}", up_nolbl):
            cl_score += 4
        elif re.match(rf"^(?:IF\s+COND|DOWHILE\s+COND|DOUNTIL\s+COND|DOFOR\s+VAR|ENDSELECT){IBMI_B_R}", up_nolbl):
            cl_score += 3
    return cl_score >= 4 and cl_score > rpg_score


def _cl_extract_param(stmt_up, kw_name):
    """Ekstrak nilai di dalam KW(...) pada perintah CL (mendukung kurung bersarang & kutip)."""
    masked = _strip_rpg_string_literals(stmt_up)
    m = re.search(rf"{IBMI_B_L}{kw_name}\s*\(", masked)
    if not m:
        return ""
    i = m.end()
    n = len(stmt_up)
    depth = 1
    in_q = False
    start = i
    while i < n:
        ch = stmt_up[i]
        if ch == "'":
            if in_q and i + 1 < n and stmt_up[i + 1] == "'":
                i += 2
                continue
            in_q = not in_q
        elif not in_q:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return stmt_up[start:i].strip()
        i += 1
    return stmt_up[start:].strip()


def _cl_extract_vars(text_up):
    """Ekstrak semua variabel CL (&VARNAME) di luar literal string."""
    if not text_up or "&" not in text_up:
        return []
    cleaned = _strip_rpg_string_literals(text_up)
    return list(dict.fromkeys(re.findall(r"&[A-Z#@$][A-Z0-9#@$_]*", cleaned)))


def _cl_split_lib_obj(raw_spec):
    """Pisahkan 'LIB/OBJ' atau 'OBJ' dari parameter CL (buang tanda kutip & kurung berlebih)."""
    s = (raw_spec or "").strip().strip("()").strip().strip("'\"")
    if not s:
        return "", ""
    s = re.sub(r"\s*/\s*", "/", s)
    s = s.split()[0].strip("()'\"")
    if "/" in s:
        lb, ob = s.split("/", 1)
        return lb.strip("'\""), ob.strip("'\"")
    return "", s

