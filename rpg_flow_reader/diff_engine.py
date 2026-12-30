"""Side-by-Side RPG / CL Source Diff Engine & HTML/TXT Report Exporter."""

import datetime
import difflib
import html as html_lib
import re
import time

from .analyzer.helpers import (
    _detect_implicit_col1_full_free,
    _detect_is_cl_source,
    _is_ctdata_marker,
    _is_fixed_comment,
    _is_free_directive_col1,
    _split_inline_comment,
    _strip_block_comments_inline,
)
from .config import APP_COPYRIGHT, APP_SHORT_TITLE, APP_TITLE
from .utils import clean_text

# ======================================================================
# 2E. MODUL PERBANDINGAN SOURCE — RPG DIFF (v8.0 FITUR 5, PURE STDLIB)
# ======================================================================
def filter_source_lines_for_diff(raw_lines, ignore_comments=True, ignore_whitespace=False):
    """Normalisasi baris source RPG (Fixed/Hybrid/Free) & CL/CLLE untuk perbandingan Diff."""
    out = []
    is_cl = _detect_is_cl_source(raw_lines)
    is_fully_free = is_cl or _detect_implicit_col1_full_free(raw_lines)
    in_free_block = False
    in_bc = False
    in_ctdata = False
    for seq_str, raw_txt in raw_lines:
        raw = clean_text(raw_txt)
        st = raw.strip()
        up = st.upper()
        if not is_cl:
            if _is_free_directive_col1(raw):
                is_fully_free = True
            elif up == "/FREE":
                in_free_block = True
            elif up == "/END-FREE":
                in_free_block = False

        cur_free = is_fully_free or in_free_block
        if (not is_cl) and (_is_ctdata_marker(raw) or in_ctdata):
            in_ctdata = True
            cmp_base = raw.rstrip()
        elif ignore_comments:
            if not st:
                continue
            if in_bc:
                cleaned_bc, in_bc, _ = _strip_block_comments_inline(raw, True)
                if not cleaned_bc.strip():
                    continue
                raw_eff = cleaned_bc
            else:
                raw_eff = raw
            if not cur_free and _is_fixed_comment(raw_eff):
                continue
            if not cur_free and (len(raw_eff) <= 5 or raw_eff[5:].strip() == ""):
                continue
            if not cur_free and len(raw_eff) >= 6:
                ch6 = raw_eff[5].upper()
                after6 = raw_eff[6:].strip()
                if ch6 in ("H", "F", "D", "I", "C", "O", "P", "E", "L") and not after6:
                    continue
                if after6.startswith(("//", "--")):
                    continue
            if is_cl:
                cleaned_bc, in_bc, _ = _strip_block_comments_inline(raw_eff, False)
                code_part = cleaned_bc
            else:
                stripped_bc, in_bc, _ = _strip_block_comments_inline(raw_eff, False, stop_at_line_comment=True)
                code_part, _ = _split_inline_comment(stripped_bc)
            if not code_part.strip():
                continue
            cmp_base = code_part[5:].rstrip() if (not cur_free and len(code_part) > 5) else code_part.rstrip()
        else:
            cmp_base = raw.rstrip()

        norm = re.sub(r"\s+", " ", cmp_base.strip()).upper() if ignore_whitespace else cmp_base
        out.append({"seq": seq_str, "raw": raw.rstrip(), "cmp": norm})
    return out


def compute_rpg_diff(lines_a, lines_b, label_a="SOURCE A", label_b="SOURCE B", ignore_comments=True, ignore_whitespace=False):
    """Komparasi side-by-side 2 source RPG berbasis difflib.SequenceMatcher."""
    t0 = time.perf_counter()
    fa = filter_source_lines_for_diff(lines_a, ignore_comments=ignore_comments, ignore_whitespace=ignore_whitespace)
    fb = filter_source_lines_for_diff(lines_b, ignore_comments=ignore_comments, ignore_whitespace=ignore_whitespace)

    sm = difflib.SequenceMatcher(None, [x["cmp"] for x in fa], [x["cmp"] for x in fb], autojunk=False)
    rows = []
    stats = {"equal": 0, "replace": 0, "insert": 0, "delete": 0}

    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            for k in range(i2 - i1):
                a, b = fa[i1 + k], fb[j1 + k]
                rows.append({"tag": "equal", "seq_a": a["seq"], "code_a": a["raw"], "seq_b": b["seq"], "code_b": b["raw"]})
                stats["equal"] += 1
        elif tag == "replace":
            span = max(i2 - i1, j2 - j1)
            for k in range(span):
                a = fa[i1 + k] if (i1 + k) < i2 else None
                b = fb[j1 + k] if (j1 + k) < j2 else None
                rtag = "replace" if (a and b) else ("insert" if b else "delete")
                rows.append({
                    "tag": rtag,
                    "seq_a": a["seq"] if a else "", "code_a": a["raw"] if a else "",
                    "seq_b": b["seq"] if b else "", "code_b": b["raw"] if b else "",
                })
                stats[rtag] += 1
        elif tag == "delete":
            for k in range(i1, i2):
                a = fa[k]
                rows.append({"tag": "delete", "seq_a": a["seq"], "code_a": a["raw"], "seq_b": "", "code_b": ""})
                stats["delete"] += 1
        elif tag == "insert":
            for k in range(j1, j2):
                b = fb[k]
                rows.append({"tag": "insert", "seq_a": "", "code_a": "", "seq_b": b["seq"], "code_b": b["raw"]})
                stats["insert"] += 1

    unified = []
    for idx_g, group in enumerate(sm.get_grouped_opcodes(3)):
        if idx_g == 0:
            unified.append(f"--- {label_a}")
            unified.append(f"+++ {label_b}")
        i1, i2 = group[0][1], group[-1][2]
        j1, j2 = group[0][3], group[-1][4]
        unified.append(f"@@ -{i1 + 1},{i2 - i1} +{j1 + 1},{j2 - j1} @@")
        for g_tag, gi1, gi2, gj1, gj2 in group:
            if g_tag == "equal":
                for x in fa[gi1:gi2]:
                    unified.append(f" {x['seq']}|{x['raw']}")
            elif g_tag in ("replace", "delete"):
                for x in fa[gi1:gi2]:
                    unified.append(f"-{x['seq']}|{x['raw']}")
                if g_tag == "replace":
                    for x in fb[gj1:gj2]:
                        unified.append(f"+{x['seq']}|{x['raw']}")
            elif g_tag == "insert":
                for x in fb[gj1:gj2]:
                    unified.append(f"+{x['seq']}|{x['raw']}")

    return {
        "label_a": label_a,
        "label_b": label_b,
        "ignore_comments": bool(ignore_comments),
        "ignore_whitespace": bool(ignore_whitespace),
        "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
        "stats": stats,
        "total_changes": stats["replace"] + stats["insert"] + stats["delete"],
        "rows": rows,
        "unified_txt": "\n".join(unified) + ("\n" if unified else "(Identik — tidak ada perbedaan kode)\n"),
    }


def build_rpg_diff_txt(diff_data):
    st = diff_data["stats"]
    hdr = [
        "=" * 94,
        f" {APP_SHORT_TITLE} — RPG/CL DIFF REPORT",
        f" {APP_COPYRIGHT}",
        f" Kiri  (A) : {diff_data['label_a']}",
        f" Kanan (B) : {diff_data['label_b']}",
        f" Filter    : Abaikan Komentar={diff_data['ignore_comments']} | Abaikan Spasi={diff_data['ignore_whitespace']}",
        f" Ringkasan : Sama={st['equal']} | Ubah={st['replace']} | Tambah={st['insert']} | Hapus={st['delete']}",
        f" Generated : {diff_data['generated_at']}",
        "=" * 94,
        "",
    ]
    return "\n".join(hdr) + diff_data["unified_txt"]


def build_rpg_diff_html(diff_data):
    st = diff_data["stats"]
    rows_html = []
    for r in diff_data["rows"]:
        t = r["tag"]
        rows_html.append(
            f'<tr class="r-{t}">'
            f'<td class="seq">{html_lib.escape(r["seq_a"])}</td>'
            f'<td class="code">{html_lib.escape(r["code_a"])}</td>'
            f'<td class="seq">{html_lib.escape(r["seq_b"])}</td>'
            f'<td class="code">{html_lib.escape(r["code_b"])}</td>'
            f"</tr>"
        )
    la = html_lib.escape(diff_data["label_a"])
    lb = html_lib.escape(diff_data["label_b"])
    return (
        f'<!DOCTYPE html><html lang="id"><head><meta charset="UTF-8">'
        f'<title>RPG Diff — {la} vs {lb}</title>'
        '<style>'
        'body{margin:0;background:#0f141c;color:#e2e8f0;font-family:"Segoe UI",sans-serif;font-size:12.5px;}'
        '.hdr{background:#0d121a;padding:12px 18px;border-bottom:1px solid #243042;}'
        '.hdr h2{margin:0 0 4px;font-size:15px;color:#38bdf8;}'
        '.meta{color:#8b9bb4;font-size:11.5px;}'
        'table{width:100%;border-collapse:collapse;font-family:"Cascadia Code",Consolas,monospace;font-size:12px;}'
        'th{position:sticky;top:0;background:#151c26;padding:6px 8px;text-align:left;border-bottom:1px solid #243042;color:#8b9bb4;}'
        'td{padding:2px 8px;white-space:pre;vertical-align:top;border-bottom:1px solid rgba(36,48,66,0.45);}'
        'td.seq{width:64px;color:#64748b;user-select:none;border-right:1px solid #243042;}'
        'tr.r-delete td:nth-child(1),tr.r-delete td:nth-child(2){background:rgba(239,68,68,0.18);}'
        'tr.r-insert td:nth-child(3),tr.r-insert td:nth-child(4){background:rgba(34,197,94,0.18);}'
        'tr.r-replace td{background:rgba(245,158,11,0.15);}'
        '</style></head><body>'
        f'<div class="hdr"><h2>RPG Diff — {la} vs {lb}</h2>'
        f'<div class="meta">Sama: {st["equal"]} · Ubah: {st["replace"]} · Tambah: {st["insert"]} · Hapus: {st["delete"]} · '
        f'Abaikan Komentar: {diff_data["ignore_comments"]} · {html_lib.escape(diff_data["generated_at"])} · {html_lib.escape(APP_COPYRIGHT)}</div></div>'
        f'<table><thead><tr><th>SEQ A</th><th>{la}</th><th>SEQ B</th><th>{lb}</th></tr></thead>'
        f'<tbody>{"".join(rows_html)}</tbody></table></body></html>'
    )


