"""Pure-stdlib exporters: Excel (.xlsx), Mermaid.js (.mmd), Draw.io (.drawio), Process Flow (.txt)."""

import datetime
import html as html_lib
import io
import math
import re
import zipfile
from collections import defaultdict
from xml.sax.saxutils import escape as xml_escape

from .config import APP_COPYRIGHT, APP_SHORT_TITLE, APP_TITLE

# ======================================================================
# 2B. EXPORTER PURE-STDLIB: EXCEL (.XLSX), MERMAID.JS (.MMD) & DRAW.IO
# ======================================================================
def _col_idx_to_excel_letter(idx_1based):
    res = ""
    n = idx_1based
    while n > 0:
        n, rem = divmod(n - 1, 26)
        res = chr(65 + rem) + res
    return res


_RE_XLSX_ILLEGAL_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff]")


def _sanitize_xlsx_text(val):
    s = _RE_XLSX_ILLEGAL_XML.sub(" ", str("" if val is None else val))
    if s and (s[0] in ("=", "+", "@", "\t", "\r") or (s[0] == "-" and len(s) > 1 and not s[1:].replace(".", "", 1).isdigit())):
        s = "'" + s
    if len(s) > 32767:
        s = s[:32764] + "..."
    return xml_escape(s)


def _build_xlsx_sheet_xml(headers, rows, col_widths=None):
    all_rows = [headers] + list(rows)
    ncols = max(1, len(headers))
    if not col_widths:
        col_widths = []
        for c in range(ncols):
            max_len = len(str(headers[c])) if c < len(headers) else 10
            for r in rows[:300]:
                if c < len(r) and r[c] is not None:
                    max_len = max(max_len, min(68, len(str(r[c]))))
            col_widths.append(max(12, min(62, max_len + 4)))

    parts = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
        '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>',
        '<sheetFormatPr defaultRowHeight="18"/>',
        '<cols>',
    ]
    for ci, w in enumerate(col_widths, 1):
        parts.append(f'<col min="{ci}" max="{ci}" width="{w:.1f}" customWidth="1"/>')
    parts.append('</cols><sheetData>')

    for r_idx, row in enumerate(all_rows, 1):
        is_hdr = (r_idx == 1)
        row_h = ' ht="24" customHeight="1"' if is_hdr else ''
        parts.append(f'<row r="{r_idx}"{row_h}>')
        for c_idx in range(1, ncols + 1):
            val = row[c_idx - 1] if (c_idx - 1) < len(row) else ""
            ref = f"{_col_idx_to_excel_letter(c_idx)}{r_idx}"
            if is_hdr:
                style = 1
            else:
                style = 3 if (r_idx % 2 == 1) else 2
            if not is_hdr and isinstance(val, (int, float)) and not isinstance(val, bool) and (isinstance(val, int) or math.isfinite(val)):
                parts.append(f'<c r="{ref}" s="{style}"><v>{val}</v></c>')
            else:
                txt = _sanitize_xlsx_text(val)
                parts.append(f'<c r="{ref}" t="inlineStr" s="{style}"><is><t xml:space="preserve">{txt}</t></is></c>')
        parts.append('</row>')

    last_col = _col_idx_to_excel_letter(ncols)
    last_row = max(1, len(all_rows))
    parts.append('</sheetData>')
    parts.append(f'<autoFilter ref="A1:{last_col}{last_row}"/>')
    parts.append('</worksheet>')
    return "".join(parts).encode("utf-8")


def build_impact_xlsx_bytes(payload):
    """
    Membangun file Microsoft Excel (.xlsx) multi-sheet 100% menggunakan pustaka standar Python
    (tanpa openpyxl/pandas) sehingga ringan saat dikompilasi ke .exe.
    """
    meta = payload.get("meta", {})
    stats = payload.get("stats", {})
    impact = payload.get("impact", {})
    outline = payload.get("outline", {})

    crud_rows = impact.get("crud") or []
    call_rows = impact.get("calls") or []
    dta_rows = impact.get("dtaaras") or []
    srv_rows = impact.get("srvpgms") or []
    soft_rows = outline.get("soft_unused") or []
    warn_rows = outline.get("warnings") or []
    srs_alive = [s for s in (outline.get("subroutines") or []) if s.get("alive")]
    srs_dead = [s for s in (outline.get("subroutines") or []) if not s.get("alive")]

    # Sheet 1: Ringkasan
    s1_headers = ["Parameter", "Nilai", "Keterangan"]
    s1_rows = [
        ["Program", meta.get("program", ""), "Objek utama yang dianalisis"],
        ["Source", meta.get("source", ""), "Library/SourceFile(Member)"],
        ["Dialek RPG", meta.get("dialect", ""), "Fixed RPG III / RPG IV / Hybrid / Full-Free"],
        ["Waktu Analisis", meta.get("generated_at", ""), APP_COPYRIGHT],
        ["DSPPGMREF", "AKTIF" if impact.get("pgmref_found") else "TIDAK TERSEDIA (FALLBACK)", "Peta Record Format & Referensi Objek"],
        ["Total Baris", stats.get("total", 0), "Jumlah seluruh baris source asli"],
        ["Baris Aktif", stats.get("active", 0), "Baris aktif di Clean Flow"],
        ["Baris Dihapus (Tingkat 1)", stats.get("deleted", 0), "Komentar, baris kosong, dead block, unused SR/Proc"],
        ["Unused Decl (Tingkat 2)", stats.get("soft_unused_items", 0), "Variabel, File, DS, PR, KLIST, PLIST, TAG tidak terpakai"],
        ["Warnings (Tingkat 3)", stats.get("warnings", 0), "Write-Only Var/Ind, Field-Only PF, Unverified File"],
        ["Subroutine Aktif / Mati", f"{len(srs_alive)} / {len(srs_dead)}", "Hasil BFS reachability dari Mainline"],
        ["File / Tabel Disentuh (CRUD)", len(crud_rows), "Gabungan RPG I/O dan EXEC SQL"],
        ["External Program CALL", len(call_rows), "CALL / CALLB / CALLP EXTPGM / DSPPGMREF"],
        ["Data Area (*DTAARA)", len(dta_rows), "Referensi *DTAARA dari DSPPGMREF & source"],
        ["Service Program (*SRVPGM)", len(srv_rows), "Referensi *SRVPGM non-sistem dari DSPPGMREF"],
    ]

    # Sheet 2: CRUD_Database
    s2_headers = ["File / Tabel", "Record Formats", "Sumber", "Operasi CRUD", "Jumlah Akses", "Lokasi (SEQ & Routine)"]
    s2_rows = []
    for c in crud_rows:
        refs_str = ", ".join(f"{r['seq']}({r['op']}@{r['routine']})" for r in (c.get("refs") or [])[:20])
        if c.get("count", 0) > 20:
            refs_str += f" (+{c['count'] - 20} lagi)"
        s2_rows.append([
            c.get("name", ""),
            ", ".join(c.get("formats") or []),
            " + ".join(c.get("sources") or []),
            ", ".join(c.get("ops") or []),
            c.get("count", 0),
            refs_str,
        ])
    if not s2_rows:
        s2_rows.append(["(Tidak ada operasi file/tabel terdeteksi)", "", "", "", 0, ""])

    # Sheet 3: External_CALL
    s3_headers = ["Program Eksternal", "Library (DSPPGMREF)", "Jumlah Panggilan", "Lokasi Panggilan (SEQ & Routine)"]
    s3_rows = []
    for cl in call_rows:
        pgm_disp = cl.get("program", "")
        if cl.get("is_var") and cl.get("var_name"):
            hints = ", ".join(cl.get("var_hints") or [])
            pgm_disp = f"*VARIABLE ({cl['var_name']})" + (f" -> {hints}" if hints else "")
        refs_str = ", ".join(f"{r['seq']}({r['op']}@{r['routine']})" for r in (cl.get("refs") or [])[:20])
        if cl.get("count", 0) > 20:
            refs_str += f" (+{cl['count'] - 20} lagi)"
        s3_rows.append([
            pgm_disp,
            cl.get("lib", ""),
            cl.get("count", 0),
            refs_str,
        ])
    if not s3_rows:
        s3_rows.append(["(Tidak ada panggilan program eksternal)", "", 0, ""])

    # Sheet 4: DTAARA_SRVPGM
    s4_headers = ["Tipe Objek", "Nama Objek", "Library", "Sumber Deteksi"]
    s4_rows = []
    for d in dta_rows:
        s4_rows.append(["*DTAARA", d.get("name", ""), d.get("lib", ""), d.get("source", "")])
    for sp in srv_rows:
        s4_rows.append(["*SRVPGM", sp.get("name", ""), sp.get("lib", ""), sp.get("source", "")])
    if not s4_rows:
        s4_rows.append(["(Tidak ada *DTAARA atau *SRVPGM terdeteksi)", "", "", ""])

    # Sheet 5: Unused_Warnings
    s5_headers = ["Tingkat", "Kategori", "Nama Item", "SEQ", "Keterangan Detail"]
    s5_rows = []
    for u in soft_rows:
        s5_rows.append(["Tingkat 2 (Redup)", u.get("kind", ""), u.get("name", ""), u.get("seq", ""), u.get("reason", "")])
    for w in warn_rows:
        s5_rows.append(["Tingkat 3 (Warning)", w.get("kind", ""), w.get("name", ""), w.get("seq", ""), w.get("reason", "")])
    if not s5_rows:
        s5_rows.append(["-", "-", "(Tidak ada Unused Decl maupun Warning)", "", ""])

    sheets = [
        ("Ringkasan", s1_headers, s1_rows),
        ("CRUD_Database", s2_headers, s2_rows),
        ("External_CALL", s3_headers, s3_rows),
        ("DTAARA_SRVPGM", s4_headers, s4_rows),
        ("Unused_Warnings", s5_headers, s5_rows),
    ]

    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<fonts count="2">'
        '<font><sz val="10"/><color rgb="FF0F172A"/><name val="Calibri"/></font>'
        '<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'
        '</fonts>'
        '<fills count="4">'
        '<fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FF1E3A5F"/><bgColor indexed="64"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFF1F5F9"/><bgColor indexed="64"/></patternFill></fill>'
        '</fills>'
        '<borders count="2">'
        '<border><left/><right/><top/><bottom/><diagonal/></border>'
        '<border>'
        '<left style="thin"><color rgb="FFCBD5E1"/></left>'
        '<right style="thin"><color rgb="FFCBD5E1"/></right>'
        '<top style="thin"><color rgb="FFCBD5E1"/></top>'
        '<bottom style="thin"><color rgb="FFCBD5E1"/></bottom>'
        '<diagonal/>'
        '</border>'
        '</borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="4">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
        '</cellXfs>'
        '</styleSheet>'
    ).encode("utf-8")

    content_types = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
        '<Default Extension="xml" ContentType="application/xml"/>',
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>',
    ]
    wb_sheets = []
    wb_rels = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
        '<Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>',
    ]
    for idx_s, (sname, _, _) in enumerate(sheets, 1):
        content_types.append(
            f'<Override PartName="/xl/worksheets/sheet{idx_s}.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
        wb_sheets.append(f'<sheet name="{xml_escape(sname)}" sheetId="{idx_s}" r:id="rId{idx_s}"/>')
        wb_rels.append(
            f'<Relationship Id="rId{idx_s}" '
            f'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{idx_s}.xml"/>'
        )
    content_types.append('</Types>')
    wb_rels.append('</Relationships>')

    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets>' + "".join(wb_sheets) + '</sheets></workbook>'
    ).encode("utf-8")

    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        '</Relationships>'
    ).encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "".join(content_types).encode("utf-8"))
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", "".join(wb_rels).encode("utf-8"))
        zf.writestr("xl/styles.xml", styles_xml)
        for idx_s, (_, hdrs, rws) in enumerate(sheets, 1):
            zf.writestr(f"xl/worksheets/sheet{idx_s}.xml", _build_xlsx_sheet_xml(hdrs, rws))
    return buf.getvalue()


def _sanitize_mermaid_label(txt, max_len=52, fallback="NODE"):
    s = re.sub(r"\s+", " ", str(txt or "").strip())
    if len(s) > max_len:
        s = s[:max(1, max_len - 3)].rstrip() + "..."
    s = (
        s.replace("\\", "/")
        .replace('"', "'")
        .replace("`", "'")
        .replace("#", "No.")
        .replace("|", "/")
        .replace(";", ",")
        .replace("[", "(")
        .replace("]", ")")
        .replace("{", "(")
        .replace("}", ")")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return s or fallback



def _filter_process_nodes(nodes, super_compact=False):
    """Jika super_compact=True, hanya pertahankan EXSR/PROC/CALL/STOP/JUMP & blok yang membungkusnya."""
    if not super_compact:
        return nodes
    out = []
    for nd in nodes:
        nt = nd["type"]
        if nt in ("COND", "LOOP", "SELECT", "MONITOR"):
            new_brs = []
            any_ch = False
            for br in (nd.get("branches") or []):
                f_ch = _filter_process_nodes(br.get("children") or [], True)
                if f_ch:
                    any_ch = True
                new_brs.append(dict(br, children=f_ch))
            if not any_ch:
                continue
            if nt == "SELECT":
                new_brs = [b for b in new_brs if b["children"]]
            elif nt == "COND":
                new_brs = [b for bi, b in enumerate(new_brs) if bi == 0 or b["children"]]
            out.append(dict(nd, branches=new_brs))
        elif nt in ("EXSR", "PROC", "CALL", "STOP", "JUMP"):
            out.append(nd)
    return out


def _format_routine_summary_badges(summary):
    if not summary:
        return ""
    parts = []
    for io_it in (summary.get("io") or []):
        parts.append(f"{io_it['op']}: {', '.join(io_it['targets'][:3])}")
    for sq_it in (summary.get("sql") or []):
        parts.append(f"{sq_it['op']}: {', '.join(sq_it['targets'][:3])}")
    if summary.get("calls"):
        parts.append(f"CALL: {', '.join(summary['calls'][:3])}")
    return " · ".join(parts)


def build_process_flow_txt(payload, super_compact=False, expanded_keys=None):
    """Membangun representasi teks ASCII rapi alur proses START -> STOP (Mainline Spine)."""
    pf = payload.get("process_flow") or {}
    meta = payload.get("meta") or {}
    routines = pf.get("routines") or {}
    exp_set = set(expanded_keys or [])
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    mode_lbl = "SUPER RINGKAS (ROUTINE & CALL)" if super_compact else "FLOW BESAR (MAINLINE SPINE)"

    lines = [
        "=" * 94,
        f" {APP_SHORT_TITLE} — ALUR PROSES EKSEKUSI (START -> STOP)",
        f" {APP_COPYRIGHT}",
        f" Program   : {meta.get('program', '')}   |   Mode : {mode_lbl}",
        f" Entry     : {pf.get('entry_mode', 'CYCLE_MAIN')} {('(' + pf.get('entry_proc', '') + ')') if pf.get('entry_proc') else ''}   |   Generated : {ts}",
        "=" * 94,
        "",
        "[START]",
    ]

    def _emit_nodes(nodes, indent, stack_keys):
        eff = _filter_process_nodes(nodes, super_compact)
        for i_n, nd in enumerate(eff):
            is_last = (i_n == len(eff) - 1)
            branch_ch = "└─ " if is_last else "├─ "
            sub_pad = indent + ("   " if is_last else "│  ")
            nt = nd["type"]
            seq_tag = f"[SEQ {nd.get('seq', '')}] " if nd.get("seq") else ""

            if nt in ("EXSR", "PROC"):
                tkey = nd.get("target_key") or ""
                trobj = routines.get(tkey)
                badge = _format_routine_summary_badges(trobj.get("summary") if trobj else None)
                util_str = f" [Util · {nd.get('call_count', 0)}x]" if nd.get("is_util") else ""
                b_str = f"  ·  {badge}" if badge else ""
                lines.append(f"{indent}{branch_ch}{seq_tag}[{nt}] {nd.get('target', nd.get('label'))}{util_str}{b_str}")
                if tkey and tkey in exp_set and trobj:
                    if tkey in stack_keys:
                        lines.append(f"{sub_pad}└─ (↻ rekursif ke {nd.get('target')})")
                    else:
                        t_nodes = _filter_process_nodes(trobj.get("nodes") or [], super_compact)
                        if t_nodes:
                            _emit_nodes(t_nodes, sub_pad, stack_keys | {tkey})
                        else:
                            lines.append(f"{sub_pad}└─ (hanya manipulasi variabel lokal)")
            elif nt in ("COND", "LOOP", "SELECT", "MONITOR"):
                brs = nd.get("branches") or []
                for bi, br in enumerate(brs):
                    b_ch = branch_ch if bi == 0 else ("└─ " if (bi == len(brs) - 1 and is_last) else "├─ ")
                    b_pad = indent + ("   " if (bi == len(brs) - 1 and is_last) else "│  ")
                    b_seq = f"[SEQ {br.get('seq', '')}] " if br.get("seq") else ""
                    lines.append(f"{indent}{b_ch}{b_seq}[{br.get('op', nt)}] {br.get('label', '')}")
                    if br.get("children"):
                        _emit_nodes(br["children"], b_pad, stack_keys)
                    else:
                        lines.append(f"{b_pad}└─ (aksi internal)")
            else:
                lines.append(f"{indent}{branch_ch}{seq_tag}[{nt}] {nd.get('label', '')}")

    if pf.get("has_inzsr") and pf.get("inzsr_key") in routines:
        inz = routines[pf["inzsr_key"]]
        b_inz = _format_routine_summary_badges(inz.get("summary"))
        lines.append(f"  ├─ [INIT] {inz['name']} (SEQ {inz['seq']}){('  ·  ' + b_inz) if b_inz else ''}")
        if pf["inzsr_key"] in exp_set:
            _emit_nodes(inz.get("nodes") or [], "  │  ", {pf["inzsr_key"]})

    main_r = routines.get(pf.get("main_key", "MAINLINE")) or {}
    m_nodes = _filter_process_nodes(main_r.get("nodes") or [], super_compact)
    if m_nodes:
        _emit_nodes(m_nodes, "  ", {pf.get("main_key", "MAINLINE")})
    else:
        lines.append("  └─ (Tidak ada milestone eksekusi pada mainline)")

    lines.append("[STOP]")

    errs = pf.get("error_handlers") or []
    if errs:
        lines.append("")
        lines.append("-" * 60)
        lines.append("[ERROR / EXCEPTION HANDLERS]")
        for eh in errs:
            erobj = routines.get(eh["key"])
            b_eh = _format_routine_summary_badges(erobj.get("summary") if erobj else None)
            lines.append(f"  ├─ [{eh['kind']}] {eh['name']} (SEQ {eh['seq']}){('  ·  ' + b_eh) if b_eh else ''}")
            if eh["key"] in exp_set and erobj:
                _emit_nodes(erobj.get("nodes") or [], "  │  ", {eh["key"]})

    return "\n".join(lines) + "\n"


def _build_process_graph_model(payload, super_compact=False, expanded_keys=None):
    """
    Membangun model graf flowchart sejati (nodes, edges) dari Mainline Spine untuk Mermaid.js & Draw.io:
    - Cabang IF tanpa ELSE menyambungkan jalur 'Tidak' langsung ke langkah berikutnya.
    - Node STOP (RETURN / *INLR = *ON) langsung menuju node STOP akhir (tidak menyambung ke kode setelahnya).
    - Loop (DOW/DOU/FOR) mengalirkan 'Loop' ke isi, 'Ulang' kembali ke kondisi loop, dan 'Selesai' ke langkah berikut.
    """
    pf = payload.get("process_flow") or {}
    meta = payload.get("meta") or {}
    routines = pf.get("routines") or {}
    exp_set = set(expanded_keys or [])

    nodes = []
    edges = []
    node_ids = set()
    counter = [0]
    row_cursor = [1]

    def next_id(prefix="P"):
        counter[0] += 1
        return f"{prefix}_{counter[0]}"

    def add_node(nid, label, shape="proc", col=0, row=0):
        if nid not in node_ids:
            node_ids.add(nid)
            nodes.append({"id": nid, "label": label, "shape": shape, "col": col, "row": row})

    def add_edge(src, dst, label=""):
        if src in node_ids and dst in node_ids:
            edges.append({"src": src, "dst": dst, "label": label})

    pgm_lbl = meta.get("program", "PROGRAM")
    add_node("P_START", f"START: {pgm_lbl}", "start", col=0, row=0)
    # tails adalah list of (node_id, edge_label) yang akan disambungkan ke node berikutnya
    cur_tails = [("P_START", "")]
    early_stop_nodes = []

    def connect_all(tails, dst_id, override_lbl=""):
        for src_id, t_lbl in tails:
            add_edge(src_id, dst_id, override_lbl or t_lbl)

    def emit_list(nlist, in_tails, depth, stack_keys):
        tails = list(in_tails)
        eff = _filter_process_nodes(nlist, super_compact)
        i = 0
        while i < len(eff):
            if counter[0] >= 600 or not tails:
                break
            nd = eff[i]
            nt = nd["type"]

            # Gabungkan *INLR = *ON diikuti langsung RETURN menjadi 1 kotak rapi
            if nt == "STOP" and nd.get("op") == "*INLR" and i + 1 < len(eff) and eff[i + 1]["type"] == "STOP" and eff[i + 1].get("op") in ("RETURN", "RETRN"):
                nid = next_id("ST")
                add_node(nid, "*INLR = *ON / RETURN", "end", col=min(depth, 10), row=row_cursor[0])
                row_cursor[0] += 1
                connect_all(tails, nid)
                early_stop_nodes.append(nid)
                tails = []
                i += 2
                continue

            if nt in ("EXSR", "PROC"):
                tkey = nd.get("target_key") or ""
                trobj = routines.get(tkey)
                badge = _format_routine_summary_badges(trobj.get("summary") if trobj else None)
                util_s = f" (Util {nd.get('call_count', 0)}x)" if nd.get("is_util") else ""
                lbl = f"[{nt}] {nd.get('target')}{util_s}" + (f" | {badge[:34]}" if badge else "")
                nid = next_id("SR")
                add_node(nid, lbl, "proc", col=min(depth, 10), row=row_cursor[0])
                row_cursor[0] += 1
                connect_all(tails, nid)
                tails = [(nid, "")]
                if tkey and tkey in exp_set and trobj and tkey not in stack_keys:
                    sub_tails = emit_list(trobj.get("nodes") or [], [(nid, "masuk")], depth + 1, stack_keys | {tkey})
                    tails = sub_tails if sub_tails else [(nid, "")]
            elif nt == "COND":
                brs = nd.get("branches") or []
                br0 = brs[0] if brs else nd
                nid = next_id("CND")
                add_node(nid, f"[{br0.get('op', 'IF')}] {br0.get('label', '')}", "cond", col=min(depth, 10), row=row_cursor[0])
                row_cursor[0] += 1
                connect_all(tails, nid)

                out_tails = []
                has_else = False
                for bi, br in enumerate(brs):
                    b_op = (br.get("op") or "").upper()
                    if b_op == "ELSE":
                        has_else = True
                    b_lbl = "Ya" if bi == 0 else ("Tidak" if b_op == "ELSE" else b_op)
                    if br.get("children"):
                        br_out = emit_list(br["children"], [(nid, b_lbl)], depth + 1, stack_keys)
                        out_tails.extend(br_out)
                    elif bi == 0:
                        out_tails.append((nid, "Ya"))
                if not has_else:
                    out_tails.append((nid, "Tidak"))
                tails = out_tails
            elif nt == "LOOP":
                brs = nd.get("branches") or []
                br0 = brs[0] if brs else nd
                nid = next_id("LP")
                add_node(nid, f"[{br0.get('op', 'DOW')}] {br0.get('label', '')}", "cond", col=min(depth, 10), row=row_cursor[0])
                row_cursor[0] += 1
                connect_all(tails, nid)
                if br0.get("children"):
                    body_out = emit_list(br0["children"], [(nid, "Loop")], depth + 1, stack_keys)
                    for b_src, _ in body_out:
                        add_edge(b_src, nid, "Ulang")
                tails = [(nid, "Selesai")]
            elif nt in ("SELECT", "MONITOR"):
                brs = nd.get("branches") or []
                nid = next_id("SEL")
                add_node(nid, f"[{nt}] {nd.get('label', nt)}", "cond", col=min(depth, 10), row=row_cursor[0])
                row_cursor[0] += 1
                connect_all(tails, nid)
                out_tails = []
                for br in brs:
                    if br.get("children"):
                        br_out = emit_list(br["children"], [(nid, br.get("op", "WHEN"))], depth + 1, stack_keys)
                        out_tails.extend(br_out)
                tails = out_tails if out_tails else [(nid, "")]
            elif nt == "CALL":
                nid = next_id("CL")
                add_node(nid, f"CALL {nd.get('target', '')}", "call", col=min(depth, 10), row=row_cursor[0])
                row_cursor[0] += 1
                connect_all(tails, nid)
                tails = [(nid, "")]
            elif nt in ("IO", "SQL"):
                nid = next_id("IO")
                add_node(nid, nd.get("label", nt), "sql", col=min(depth, 10), row=row_cursor[0])
                row_cursor[0] += 1
                connect_all(tails, nid)
                tails = [(nid, "")]
            elif nt == "JUMP":
                nid = next_id("JP")
                add_node(nid, nd.get("label", "GOTO"), "proc", col=min(depth, 10), row=row_cursor[0])
                row_cursor[0] += 1
                connect_all(tails, nid)
                tails = [(nid, "")]
            elif nt == "STOP":
                nid = next_id("ST")
                add_node(nid, nd.get("label", "STOP"), "end", col=min(depth, 10), row=row_cursor[0])
                row_cursor[0] += 1
                connect_all(tails, nid)
                if nd.get("op") in ("RETURN", "RETRN", "LEAVESR"):
                    if nd.get("is_prog_exit", True) and not stack_keys - {pf.get("main_key", "MAINLINE")}:
                        early_stop_nodes.append(nid)
                    tails = []
                else:
                    tails = [(nid, "")]
            i += 1
        return tails

    if pf.get("has_inzsr") and pf.get("inzsr_key") in routines:
        inz = routines[pf["inzsr_key"]]
        b_inz = _format_routine_summary_badges(inz.get("summary"))
        nid_inz = next_id("INIT")
        add_node(nid_inz, f"[INIT] {inz['name']}" + (f" | {b_inz[:34]}" if b_inz else ""), "proc", col=0, row=row_cursor[0])
        row_cursor[0] += 1
        connect_all(cur_tails, nid_inz, "Init")
        cur_tails = [(nid_inz, "")]
        if pf["inzsr_key"] in exp_set:
            sub_t = emit_list(inz.get("nodes") or [], [(nid_inz, "isi")], 1, {pf["inzsr_key"]})
            if sub_t:
                cur_tails = sub_t

    main_r = routines.get(pf.get("main_key", "MAINLINE")) or {}
    cur_tails = emit_list(main_r.get("nodes") or [], cur_tails, 0, {pf.get("main_key", "MAINLINE")})

    add_node("P_STOP", "STOP", "end", col=0, row=row_cursor[0])
    row_cursor[0] += 1
    connect_all(cur_tails, "P_STOP")
    for es in early_stop_nodes:
        add_edge(es, "P_STOP", "")

    for eh in (pf.get("error_handlers") or []):
        erobj = routines.get(eh["key"])
        b_eh = _format_routine_summary_badges(erobj.get("summary") if erobj else None)
        eid = next_id("ERR")
        add_node(eid, f"[{eh['kind']}] {eh['name']}" + (f" | {b_eh[:30]}" if b_eh else ""), "call", col=2, row=row_cursor[0])
        row_cursor[0] += 1

    return {"title": f"Alur Proses (Start -> Stop) — {pgm_lbl}", "direction": "TD", "nodes": nodes, "edges": edges}


def _build_flow_graph_model(payload, mode="callgraph", target_block_id="", super_compact=False, expanded_keys=None):
    if mode == "process":
        return _build_process_graph_model(payload, super_compact=super_compact, expanded_keys=expanded_keys)
    """
    Membangun model graf (nodes, edges) dari AST payload untuk diekspor ke Mermaid.js maupun Draw.io.
    - mode == "callgraph": Alur panggilan Mainline -> Subroutine/Procedure -> External CALL.
    - mode == "flowchart": Flowchart logika blok (IF/ELSE/DOW/SELECT/MONITOR/EXSR/SQL) dari 1 SR/Proc/Mainline.
    """
    nodes = []   # [{"id": str, "label": str, "shape": "start"|"proc"|"cond"|"call"|"sql"|"end", "col": int, "row": int}]
    edges = []   # [{"src": str, "dst": str, "label": str}]
    node_ids = set()

    def add_node(nid, label, shape="proc", col=0, row=0):
        if nid not in node_ids:
            node_ids.add(nid)
            nodes.append({"id": nid, "label": label, "shape": shape, "col": col, "row": row})

    def add_edge(src, dst, label=""):
        if src in node_ids and dst in node_ids:
            edges.append({"src": src, "dst": dst, "label": label})

    meta = payload.get("meta", {})
    blocks = payload.get("blocks", {})
    outline = payload.get("outline", {})
    impact = payload.get("impact", {})

    if mode == "callgraph":
        pgm_lbl = meta.get("program", "MAINLINE")
        add_node("N_MAIN", f"MAINLINE ({pgm_lbl})", "start", col=0, row=0)

        sr_id_map = {}
        sr_base_map = {}
        row_r = 0
        for sr in (outline.get("subroutines") or []):
            if not sr.get("alive"):
                continue
            nid = f"SR_{len(sr_id_map) + 1}"
            lbl_u = (sr.get("label") or sr["name"]).upper()
            sr_id_map[lbl_u] = nid
            sr_base_map.setdefault(sr["name"].upper(), nid)
            add_node(nid, f"SR: {sr['label']}", "proc", col=1, row=row_r)
            row_r += 1

        proc_id_map = {}
        for pr in (outline.get("procedures") or []):
            if not pr.get("alive"):
                continue
            nid = f"PR_{len(proc_id_map) + 1}"
            proc_id_map[pr["name"].upper()] = nid
            add_node(nid, f"PROC: {pr['name']}", "proc", col=1, row=row_r)
            row_r += 1

        ext_id_map = {}
        row_e = 0
        for cl in (impact.get("calls") or []):
            pnm = cl["program"]
            ekey = (pnm, cl.get("var_name", ""))
            nid = f"EXT_{len(ext_id_map) + 1}"
            ext_id_map[ekey] = nid
            disp_lbl = f"CALL *VAR ({cl['var_name']})" if (cl.get("is_var") and cl.get("var_name")) else f"CALL {pnm}"
            add_node(nid, disp_lbl, "call", col=2, row=row_e)
            row_e += 1

        edge_counts = defaultdict(int)
        # Bangun edge dari callers di outline SR/Proc
        for sr in (outline.get("subroutines") or []):
            if not sr.get("alive"):
                continue
            dst = sr_id_map.get((sr.get("label") or sr["name"]).upper())
            for cl in (sr.get("callers") or []):
                caller_nm = (cl.get("caller") or "MAINLINE").upper()
                if caller_nm == "MAINLINE":
                    src = "N_MAIN"
                else:
                    src = sr_id_map.get(caller_nm) or proc_id_map.get(caller_nm) or sr_base_map.get(caller_nm.split(".")[-1]) or "N_MAIN"
                edge_counts[(src, dst, "EXSR")] += 1

        for pr in (outline.get("procedures") or []):
            if not pr.get("alive"):
                continue
            dst = proc_id_map.get(pr["name"].upper())
            for cl in (pr.get("callers") or []):
                caller_nm = (cl.get("caller") or "MAINLINE").upper()
                if caller_nm == "MAINLINE":
                    src = "N_MAIN"
                else:
                    src = sr_id_map.get(caller_nm) or proc_id_map.get(caller_nm) or sr_base_map.get(caller_nm.split(".")[-1]) or "N_MAIN"
                edge_counts[(src, dst, "PROC")] += 1

        for cl in (impact.get("calls") or []):
            dst = ext_id_map.get((cl["program"], cl.get("var_name", "")))
            for rf in (cl.get("refs") or []):
                rt = (rf.get("routine") or "MAINLINE").upper()
                if rt == "MAINLINE" or rt.startswith("LIB:"):
                    src = "N_MAIN"
                else:
                    src = sr_id_map.get(rt) or proc_id_map.get(rt) or sr_base_map.get(rt.split(".")[-1]) or "N_MAIN"
                edge_counts[(src, dst, "CALL")] += 1

        for (src, dst, lbl), cnt in edge_counts.items():
            add_edge(src, dst, f"{lbl} ({cnt}x)" if cnt > 1 else lbl)

        return {"title": f"Call Graph — {pgm_lbl}", "direction": "LR", "nodes": nodes, "edges": edges}

    # Mode Flowchart (1 Subroutine/Procedure tertentu, atau Mainline)
    target_blk = blocks.get(target_block_id) if target_block_id else None
    if target_blk:
        title = f"Flowchart — {target_blk.get('label', target_block_id)}"
        root_children = list(target_blk.get("children_blocks") or [])
        direct_calls = list(target_blk.get("calls_sr") or [])
        direct_sql = list(target_blk.get("sql_lines") or [])
    else:
        title = f"Flowchart — MAINLINE ({meta.get('program', '')})"
        root_children = [
            bid for bid in (outline.get("root_blocks") or [])
            if blocks.get(bid, {}).get("kind") not in ("SR", "PROC", "DS", "PI", "PR")
        ]
        direct_calls = []
        direct_sql = []

    add_node("F_START", f"MULAI: {target_blk['label']}" if target_blk else "MULAI MAINLINE", "start", col=0, row=0)
    counter = [0]
    row_cursor = [1]

    def next_id(prefix="F"):
        counter[0] += 1
        return f"{prefix}_{counter[0]}"

    def emit_block(bid, prev_id, depth=0):
        b = blocks.get(bid)
        if not b or counter[0] >= 120:
            return prev_id
        kind = b.get("kind", "")
        lbl = f"[{kind}] {b.get('label', '')}"
        shape = "cond" if kind in ("IF", "DO", "FOR", "SELECT", "CAS") else "proc"
        nid = next_id("BLK")
        r_now = row_cursor[0]
        row_cursor[0] += 1
        add_node(nid, lbl, shape, col=min(depth, 4), row=r_now)
        add_edge(prev_id, nid, "")

        cur = nid
        # Tampilkan anak blok, mids, EXSR, dan SQL secara berurutan berdasarkan idx
        events = []
        for cid in (b.get("children_blocks") or []):
            cb = blocks.get(cid)
            if cb:
                events.append((cb["open_idx"], "BLK", cid))
        for md in (b.get("mids") or []):
            events.append((md["idx"], "MID", md))
        for cs in (b.get("calls_sr") or []):
            events.append((cs["idx"], "EXSR", cs))
        for sq in (b.get("sql_lines") or []):
            events.append((sq["idx"], "SQL", sq))
        events.sort(key=lambda x: x[0])

        for _, etype, edata in events:
            if counter[0] >= 120:
                break
            if etype == "BLK":
                cur = emit_block(edata, cur, depth + 1)
            elif etype == "MID":
                mid_id = next_id("MID")
                r_m = row_cursor[0]
                row_cursor[0] += 1
                add_node(mid_id, f"[{edata.get('op', 'ELSE')}] {edata.get('label', '')}", "cond", col=min(depth, 4), row=r_m)
                add_edge(nid, mid_id, "Cabang")
                cur = mid_id
            elif etype == "EXSR":
                ex_id = next_id("EX")
                r_e = row_cursor[0]
                row_cursor[0] += 1
                add_node(ex_id, f"EXSR {edata['name']} ({edata['seq']})", "call", col=min(depth + 1, 4), row=r_e)
                add_edge(cur, ex_id, "")
                cur = ex_id
            elif etype == "SQL":
                sq_id = next_id("SQ")
                r_s = row_cursor[0]
                row_cursor[0] += 1
                add_node(sq_id, f"EXEC SQL ({edata['seq']}): {edata.get('label', '')[:32]}", "sql", col=min(depth + 1, 4), row=r_s)
                add_edge(cur, sq_id, "")
                cur = sq_id
        return cur

    cur_tail = "F_START"
    # Gabungkan root children + direct EXSR/SQL milik blok target
    top_events = []
    for cid in root_children:
        cb = blocks.get(cid)
        if cb:
            top_events.append((cb["open_idx"], "BLK", cid))
    for cs in direct_calls:
        top_events.append((cs["idx"], "EXSR", cs))
    for sq in direct_sql:
        top_events.append((sq["idx"], "SQL", sq))
    top_events.sort(key=lambda x: x[0])

    for _, etype, edata in top_events:
        if counter[0] >= 120:
            break
        if etype == "BLK":
            cur_tail = emit_block(edata, cur_tail, depth=0)
        elif etype == "EXSR":
            ex_id = next_id("EX")
            r_e = row_cursor[0]
            row_cursor[0] += 1
            add_node(ex_id, f"EXSR {edata['name']} ({edata['seq']})", "call", col=0, row=r_e)
            add_edge(cur_tail, ex_id, "")
            cur_tail = ex_id
        elif etype == "SQL":
            sq_id = next_id("SQ")
            r_s = row_cursor[0]
            row_cursor[0] += 1
            add_node(sq_id, f"EXEC SQL ({edata['seq']}): {edata.get('label', '')[:32]}", "sql", col=0, row=r_s)
            add_edge(cur_tail, sq_id, "")
            cur_tail = sq_id

    add_node("F_END", "SELESAI", "end", col=0, row=row_cursor[0])
    add_edge(cur_tail, "F_END", "")
    return {"title": title, "direction": "TD", "nodes": nodes, "edges": edges}


def build_mermaid_diagram(payload, mode="callgraph", target_block_id="", super_compact=False, expanded_keys=None):
    graph = _build_flow_graph_model(payload, mode=mode, target_block_id=target_block_id, super_compact=super_compact, expanded_keys=expanded_keys)
    lines = [
        f"%% {graph['title']}",
        f"%% Generated by {APP_SHORT_TITLE} — {APP_COPYRIGHT}",
        "%%{init: {'flowchart': {'nodeSpacing': 50, 'rankSpacing': 65, 'curve': 'basis'}}}%%",
        f"flowchart {graph['direction']}",
    ]
    for nd in graph["nodes"]:
        nid = nd["id"]
        lbl = _sanitize_mermaid_label(nd["label"], 52, nid)
        sh = nd["shape"]
        if sh in ("start", "end"):
            lines.append(f'    {nid}(["{lbl}"]):::startEnd')
        elif sh == "cond":
            lines.append(f'    {nid}{{"{lbl}"}}:::condNode')
        elif sh == "call":
            lines.append(f'    {nid}[["{lbl}"]]:::callNode')
        elif sh == "sql":
            lines.append(f'    {nid}[("{lbl}")]:::sqlNode')
        else:
            lines.append(f'    {nid}["{lbl}"]:::procNode')

    for ed in graph["edges"]:
        elbl = _sanitize_mermaid_label(ed["label"], 24, "") if ed.get("label") else ""
        if elbl:
            lines.append(f'    {ed["src"]} -->|"{elbl}"| {ed["dst"]}')
        else:
            lines.append(f'    {ed["src"]} --> {ed["dst"]}')

    lines.extend([
        "    classDef startEnd fill:#0284c7,stroke:#38bdf8,color:#ffffff,stroke-width:2px;",
        "    classDef procNode fill:#1e293b,stroke:#64748b,color:#e2e8f0;",
        "    classDef condNode fill:#4c1d95,stroke:#c084fc,color:#f5f3ff;",
        "    classDef callNode fill:#831843,stroke:#f472b6,color:#fdf2f8;",
        "    classDef sqlNode fill:#134e4a,stroke:#2dd4bf,color:#f0fdfa;",
    ])
    return "\n".join(lines) + "\n"


def build_drawio_xml(payload, mode="callgraph", target_block_id="", super_compact=False, expanded_keys=None):
    """
    Generator Draw.io (.drawio) v7.0 dengan perutean panah anti-tabrakan:
    - Jarak kisi lega (380x130 px untuk TD, 340x96 px untuk LR).
    - Titik jangkar eksplisit (exitX/exitY, entryX/entryY) untuk cabang Ya/Tidak/Loop.
    - Koridor waypoints luar (max_x + 50 px) untuk panah balik Loop ('Ulang') dan early STOP
      sehingga panah tidak memotong kotak atau menimpa panah lain.
    """
    graph = _build_flow_graph_model(
        payload, mode=mode, target_block_id=target_block_id,
        super_compact=super_compact, expanded_keys=expanded_keys,
    )
    style_map = {
        "start": "rounded=1;arcSize=50;whiteSpace=wrap;html=0;fillColor=#0284c7;strokeColor=#38bdf8;fontColor=#ffffff;fontStyle=1;",
        "end": "rounded=1;arcSize=50;whiteSpace=wrap;html=0;fillColor=#0f766e;strokeColor=#2dd4bf;fontColor=#ffffff;fontStyle=1;",
        "proc": "rounded=1;arcSize=10;whiteSpace=wrap;html=0;fillColor=#1e293b;strokeColor=#64748b;fontColor=#f8fafc;",
        "cond": "rhombus;whiteSpace=wrap;html=0;fillColor=#4c1d95;strokeColor=#c084fc;fontColor=#f5f3ff;",
        "call": "shape=process;whiteSpace=wrap;html=0;backgroundOutline=1;fillColor=#831843;strokeColor=#f472b6;fontColor=#fdf2f8;",
        "sql": "shape=cylinder3;whiteSpace=wrap;html=0;boundedLbl=1;size=10;fillColor=#134e4a;strokeColor=#2dd4bf;fontColor=#f0fdfa;",
    }
    cells = [
        '<mxCell id="0"/>',
        '<mxCell id="1" parent="0"/>',
    ]
    is_lr = (graph["direction"] == "LR")
    id_to_mx = {}
    id_to_geom = {}  # nid -> (x, y, w, h, shape)
    mx_counter = 2

    # Anti-snake column wrapping untuk TD mode jika terlalu panjang ke bawah (> 14 baris)
    raw_max_col = max((nd["col"] for nd in graph["nodes"]), default=0)
    raw_max_row = max((nd["row"] for nd in graph["nodes"]), default=0)
    wrap_rows = 14 if (not is_lr and raw_max_row > 14) else 0
    col_stride = (raw_max_col + 2) if wrap_rows else 0
    occupied_cells = set()

    for nd in graph["nodes"]:
        mx_id = str(mx_counter)
        mx_counter += 1
        id_to_mx[nd["id"]] = mx_id
        sh = nd["shape"]
        w = 240 if sh == "cond" else 230
        h = 78 if sh == "cond" else 56
        c_pos = nd["col"]
        orig_row = nd["row"]
        r_pos = orig_row
        grp = 0
        if wrap_rows:
            grp = r_pos // wrap_rows
            r_pos = r_pos % wrap_rows
            c_pos = c_pos + grp * col_stride
        while (c_pos, r_pos) in occupied_cells:
            c_pos += 1
        occupied_cells.add((c_pos, r_pos))

        if is_lr:
            x = 50 + c_pos * 340
            y = 50 + r_pos * 110
        else:
            x = 70 + c_pos * 380
            y = 50 + r_pos * 135
        id_to_geom[nd["id"]] = (x, y, w, h, sh, grp, orig_row)
        val = html_lib.escape(str(nd["label"])[:80], quote=True)
        st = style_map.get(sh, style_map["proc"])
        cells.append(
            f'<mxCell id="{mx_id}" value="{val}" style="{st}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/>'
            '</mxCell>'
        )

    max_canvas_x = max((g[0] + g[2] for g in id_to_geom.values()), default=800) + 60
    max_canvas_y = max((g[1] + g[3] for g in id_to_geom.values()), default=800) + 80
    min_canvas_x = min((g[0] for g in id_to_geom.values()), default=70) - 55
    loop_corridor_idx = 0
    stop_corridor_idx = 0
    wrap_gutter_idx = 0
    pair_edge_counts = defaultdict(int)

    for ed in graph["edges"]:
        s_id, d_id = ed["src"], ed["dst"]
        s_mx, d_mx = id_to_mx.get(s_id), id_to_mx.get(d_id)
        if not (s_mx and d_mx):
            continue
        mx_id = str(mx_counter)
        mx_counter += 1
        elbl = ed.get("label", "")
        val = html_lib.escape(elbl, quote=True)
        sg = id_to_geom[s_id]
        dg = id_to_geom[d_id]
        s_grp, d_grp = sg[5], dg[5]

        # 1. Transisi maju lintas kolom akibat column-wrapping (TD mode) -> koridor antar-kolom
        if (not is_lr) and elbl != "Ulang" and d_grp > s_grp:
            mid_x = sg[0] + sg[2] + 45 + (wrap_gutter_idx % 4) * 16
            wrap_gutter_idx += 1
            st_e = (
                "edgeStyle=orthogonalEdgeStyle;rounded=0;orthogonalLoop=1;jettySize=18;endArrow=block;endFill=1;html=0;"
                "strokeColor=#38bdf8;strokeWidth=1.4;fontColor=#cbd5e1;"
                "exitX=1;exitY=0.5;exitDx=0;exitDy=0;entryX=0;entryY=0.5;entryDx=0;entryDy=0;"
            )
            pts_xml = (
                '<Array as="points">'
                f'<mxPoint x="{mid_x}" y="{sg[1] + sg[3] // 2}"/>'
                f'<mxPoint x="{mid_x}" y="{dg[1] + dg[3] // 2}"/>'
                '</Array>'
            )
            cells.append(
                f'<mxCell id="{mx_id}" value="{val}" style="{st_e}" edge="1" parent="1" source="{s_mx}" target="{d_mx}">'
                f'<mxGeometry relative="1" as="geometry">{pts_xml}</mxGeometry>'
                '</mxCell>'
            )
            continue

        # 2. Jalur balik Loop ('Ulang') atau panah naik di kolom sama/mundur (mode TD) -> koridor luar kanan
        if (not is_lr) and (elbl == "Ulang" or (s_grp == d_grp and sg[1] > dg[1]) or s_grp > d_grp):
            corridor_x = max_canvas_x + (loop_corridor_idx * 28)
            loop_corridor_idx += 1
            st_e = (
                "edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;jettySize=auto;html=0;"
                "strokeColor=#38bdf8;strokeWidth=1.5;fontColor=#cbd5e1;"
                "exitX=1;exitY=0.5;exitDx=0;exitDy=0;entryX=1;entryY=0.5;entryDx=0;entryDy=0;"
            )
            pts_xml = (
                '<Array as="points">'
                f'<mxPoint x="{corridor_x}" y="{sg[1] + sg[3] // 2}"/>'
                f'<mxPoint x="{corridor_x}" y="{dg[1] + dg[3] // 2}"/>'
                '</Array>'
            )
            cells.append(
                f'<mxCell id="{mx_id}" value="{val}" style="{st_e}" edge="1" parent="1" source="{s_mx}" target="{d_mx}">'
                f'<mxGeometry relative="1" as="geometry">{pts_xml}</mxGeometry>'
                '</mxCell>'
            )
            continue

        # 3. Jalur early RETURN -> P_STOP yang melompat jauh di kolom sama -> koridor kiri luar
        if (not is_lr) and d_id == "P_STOP" and s_grp == d_grp and (dg[1] - sg[1]) > 200 and sg[0] > 70:
            corridor_x = min_canvas_x - (stop_corridor_idx * 26)
            stop_corridor_idx += 1
            st_e = (
                "edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;jettySize=auto;html=0;"
                "strokeColor=#f87171;strokeWidth=1.4;dashed=1;fontColor=#fca5a5;"
                "exitX=0;exitY=0.5;exitDx=0;exitDy=0;entryX=0;entryY=0.5;entryDx=0;entryDy=0;"
            )
            pts_xml = (
                '<Array as="points">'
                f'<mxPoint x="{corridor_x}" y="{sg[1] + sg[3] // 2}"/>'
                f'<mxPoint x="{corridor_x}" y="{dg[1] + dg[3] // 2}"/>'
                '</Array>'
            )
            cells.append(
                f'<mxCell id="{mx_id}" value="{val}" style="{st_e}" edge="1" parent="1" source="{s_mx}" target="{d_mx}">'
                f'<mxGeometry relative="1" as="geometry">{pts_xml}</mxGeometry>'
                '</mxCell>'
            )
            continue

        # 3. Anchor eksplisit untuk cabang kondisi vs alur vertikal/horizontal normal + anti-merge
        pair_idx = pair_edge_counts[(s_id, d_id)]
        pair_edge_counts[(s_id, d_id)] = pair_idx + 1
        y_off = min(0.85, max(0.15, 0.5 + (pair_idx - 0.5) * 0.2)) if pair_idx > 0 else 0.5
        if is_lr:
            anchors = f"exitX=1;exitY={y_off:.2f};exitDx=0;exitDy=0;entryX=0;entryY={y_off:.2f};entryDx=0;entryDy=0;"
        elif sg[4] == "cond":
            if elbl in ("Ya", "Loop") or dg[0] > sg[0]:
                anchors = "exitX=1;exitY=0.5;exitDx=0;exitDy=0;entryX=0.5;entryY=0;entryDx=0;entryDy=0;"
            else:
                anchors = "exitX=0.5;exitY=1;exitDx=0;exitDy=0;entryX=0.5;entryY=0;entryDx=0;entryDy=0;"
        else:
            anchors = "exitX=0.5;exitY=1;exitDx=0;exitDy=0;entryX=0.5;entryY=0;entryDx=0;entryDy=0;"

        st_e = (
            "edgeStyle=orthogonalEdgeStyle;rounded=0;orthogonalLoop=1;jettySize=18;endArrow=block;endFill=1;html=0;"
            f"strokeColor=#38bdf8;strokeWidth=1.4;fontColor=#cbd5e1;{anchors}"
        )
        cells.append(
            f'<mxCell id="{mx_id}" value="{val}" style="{st_e}" edge="1" parent="1" source="{s_mx}" target="{d_mx}">'
            '<mxGeometry relative="1" as="geometry"/>'
            '</mxCell>'
        )

    title_esc = html_lib.escape(graph["title"], quote=True)
    page_w = max(1600, max_canvas_x + 120)
    page_h = max(1200, max_canvas_y + 120)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<mxfile host="app.diagrams.net" agent="{html_lib.escape(APP_SHORT_TITLE, quote=True)}">\n'
        f'  <diagram id="rpgflow_v7" name="{title_esc}">\n'
        f'    <mxGraphModel dx="1400" dy="900" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="{page_w}" pageHeight="{page_h}" math="0" shadow="0">\n'
        '      <root>\n        ' + "\n        ".join(cells) + '\n      </root>\n'
        '    </mxGraphModel>\n'
        '  </diagram>\n'
        '</mxfile>\n'
    )


