"""Data Structure (DS) Spec Reader Engine & Pure-Stdlib Exporters (TXT/JSON/CSV/XLSX)."""

import csv
import datetime
import io
import json
import re
import zipfile
from collections import OrderedDict, defaultdict
from functools import lru_cache
from xml.sax.saxutils import escape as xml_escape

from .analyzer.helpers import (
    _detect_implicit_col1_full_free,
    _is_ctdata_marker,
    _is_fixed_comment,
    _is_free_directive_col1,
    _looks_like_non_free_mod_remark_prefix,
    _split_inline_comment,
    _strip_block_comments_inline,
)
from .config import APP_COPYRIGHT, APP_TITLE, IBMI_B_L, IBMI_B_R, IBMI_IDENT, RE_FREE_LEADING_KW
from .exporters import _build_xlsx_sheet_xml, _sanitize_xlsx_text
from .ibmi_odbc import (
    _ARCAD_GENERATED_SCHEMA_SQL,
    _check_conn_error,
    _close_cursor_silent,
    _parse_copy_directive,
    drop_qtemp_object_silent,
    fetch_copybook_ram,
    fetch_pgmref_ram,
    safe_qcmdexc,
)
from .utils import clean_text, clean_val, is_valid_ibmi_sysname, sanitize_sysname

# ======================================================================
# 2C. DS SPEC READER ENGINE (PURE-RAM, PER-SESI & PURE-STDLIB EXPORTERS)
# ======================================================================
DS_APP_TITLE = "AS/400 RPGLE DS SPEC READER (ONLINE PURE-RAM - CLEAN TABLE & JSON)"
RE_IBMI_COLNAME = re.compile(r"^[A-Z#@$][A-Z0-9#@$_]{0,127}$")
RE_SIGNED_INT = re.compile(r"^[+-]\d+$")
SYSTEM_SCHEMAS_EXCLUDE = "'QSYS','QSYS2','SYSIBM','SYSIBMADM','SYSTOOLS','QTEMP'"
DS_COMPILER_DIRECTIVES = (
    "/TITLE", "/EJECT", "/SPACE", "/IF", "/ELSE", "/ELSEIF",
    "/ENDIF", "/DEFINE", "/UNDEFINE", "/EOF", "/SET", "/RESTORE"
)


def is_valid_ibmi_colname(name):
    nm = clean_val(name)
    return bool(RE_IBMI_COLNAME.match(nm))


def sanitize_colname(name):
    nm = clean_val(name)
    return nm if is_valid_ibmi_colname(nm) else ""


class DSSpecStore:
    """
    Penyimpanan RAM khusus DS Spec yang terisolasi 100% per ClientSession (aman Multi-User LAN).
    Menyimpan katalog DS multi-objek + metadata sementara PF/LF (SYSCOLUMNS / DSPFFD).
    """

    def __init__(self):
        self.pf_fields_by_name = defaultdict(list)  # (lib, pf_name) -> [field_dict]
        self.pf_fields_by_fmt = defaultdict(list)   # (lib, fmt_name) -> [field_dict]
        self.pf_cols_by_colname = {}                # col_name -> field_dict
        self.missing_cols = set()                   # negative cache kolom yang tidak ditemukan
        self._known_libs = []                       # cache urutan library yang ada di pf_fields_*
        self.catalog = []                           # [{"id", "prog_label", "ds_key", "ds_obj", "parser"}]
        self._id_seq = 0

    def _register_known_lib(self, lb):
        if lb and lb not in self._known_libs:
            self._known_libs.append(lb)

    def clear_pf_memory(self):
        self.pf_fields_by_name.clear()
        self.pf_fields_by_fmt.clear()
        self.pf_cols_by_colname.clear()
        self.missing_cols.clear()
        self._known_libs.clear()

    def clear_catalog_only(self):
        self.catalog.clear()
        self._id_seq = 0

    def clear(self):
        self.clear_pf_memory()
        self.catalog.clear()
        self._id_seq = 0

    def add_parser_catalog(self, prog_label, parser, replace_same_program=True):
        if replace_same_program:
            self.catalog = [it for it in self.catalog if it["prog_label"] != prog_label]
        added = []
        for ds_key, ds_obj in parser.get_catalog():
            self._id_seq += 1
            cid = f"DS_{self._id_seq:04d}"
            item = {
                "id": cid,
                "prog_label": prog_label,
                "ds_key": ds_key,
                "ds_obj": ds_obj,
                "parser": parser,
            }
            self.catalog.append(item)
            added.append(item)
        return added

    def get_by_ids(self, id_list):
        wanted = set(id_list or [])
        return [it for it in self.catalog if it["id"] in wanted]

    def lookup_pf_fields(self, pf_or_fmt, scope_libs, job_libl=None, explicit_lib=""):
        target = clean_val(pf_or_fmt)
        exp_lib = clean_val(explicit_lib)
        search_libs = []
        if exp_lib and not exp_lib.startswith("*"):
            search_libs.append(exp_lib)
        for lb in (scope_libs or []):
            if lb not in search_libs:
                search_libs.append(lb)
        for lb in (job_libl or []):
            if lb not in search_libs:
                search_libs.append(lb)
        for lb in (self._known_libs or sorted({k[0] for k in self.pf_fields_by_name.keys()} | {k[0] for k in self.pf_fields_by_fmt.keys()})):
            if lb not in search_libs:
                search_libs.append(lb)

        for lb in search_libs:
            if (lb, target) in self.pf_fields_by_name:
                return self.pf_fields_by_name[(lb, target)]
            if (lb, target) in self.pf_fields_by_fmt:
                return self.pf_fields_by_fmt[(lb, target)]
        return []

    def serialize_catalog(self, include_resolved_specs=False):
        out = []
        for it in self.catalog:
            dobj = it["ds_obj"]
            prs = it["parser"]
            needs_db = bool(dobj.get("needs_db"))
            if needs_db:
                raw_cnt = len(dobj["fields"])
                field_count = raw_cnt
                total_len = 0
            else:
                field_count = sum(1 for f in dobj["fields"] if not f.get("is_overlaid_parent"))
                total_len = dobj.get("total_length", 0)
            entry = {
                "id": it["id"],
                "program": it["prog_label"],
                "ds_key": it["ds_key"],
                "seq": dobj.get("seq", ""),
                "field_count": field_count,
                "total_length": total_len,
                "dim": dobj.get("dim", 0),
                "occurs": dobj.get("occurs", 0),
                "needs_db": needs_db,
                "resolved": bool(dobj.get("resolved")),
            }
            if include_resolved_specs and dobj.get("resolved") and not needs_db:
                rows = prs.get_clean_rows(dobj)
                warnings = analyze_payload_integrity(rows, dobj["total_length"])
                jdata = prs.get_json_structure(dobj)
                if dobj.get("dim", 0) > 1 or dobj.get("occurs", 0) > 1:
                    jdata = [jdata]
                entry["spec"] = {
                    "rows": rows,
                    "warnings": warnings,
                    "json_data": jdata,
                    "field_count": len(rows),
                    "total_length": dobj["total_length"],
                }
            out.append(entry)
        return out


def calc_ibmi_byte_size(dtype, length, varying=False, varying_prefix=0):
    dt = clean_val(dtype)
    try:
        ln = int(length or 0)
    except Exception:
        ln = 0

    if dt in ("P", "PACKED", "DECIMAL", "DEC"):
        return (ln // 2) + 1 if ln > 0 else 0
    if dt in ("I", "INT", "U", "UNS", "INTEGER", "SMALLINT", "BIGINT"):
        if ln <= 3:
            return 1
        if ln <= 5:
            return 2
        if ln <= 10:
            return 4
        return 8
    if dt in ("B", "BINDEC"):
        if ln <= 4:
            return 2
        if ln >= 18:
            return 8
        return 4
    if dt in ("F", "FLOAT"):
        return 4 if ln <= 4 else 8
    if dt in ("D", "DATE"):
        return ln if ln > 0 else 10
    if dt in ("T", "TIME"):
        return ln if ln > 0 else 8
    if dt in ("Z", "TIMESTAMP"):
        return ln if ln > 0 else 26
    if dt in ("N", "IND"):
        return 1
    if dt in ("*", "POINTER"):
        return 16
    if dt in ("C", "UCS2", "G", "GRAPH", "GRAPHIC"):
        if varying:
            prefix = varying_prefix if varying_prefix in (2, 4) else (4 if ln > 65535 else 2)
            return (ln * 2 + prefix) if ln > 0 else prefix
        return ln * 2
    if dt in ("VARUCS2", "VARGRAPH"):
        prefix = varying_prefix if varying_prefix in (2, 4) else (4 if ln > 65535 else 2)
        return (ln * 2 + prefix) if ln > 0 else prefix
    if dt == "VARCHAR" or varying:
        prefix = varying_prefix if varying_prefix in (2, 4) else (4 if ln > 65535 else 2)
        return (ln + prefix) if ln > 0 else prefix
    return ln


def byte_span_to_display_length(dtype, byte_span):
    dt = clean_val(dtype)
    if byte_span <= 0:
        return 0
    if dt in ("P", "PACKED", "DECIMAL", "DEC"):
        return (byte_span * 2) - 1
    if dt in ("B", "BINDEC"):
        return 4 if byte_span <= 2 else 9
    if dt in ("I", "INT", "U", "UNS"):
        return {1: 3, 2: 5, 4: 10, 8: 20}.get(byte_span, byte_span)
    return byte_span


def format_ds_type_label(dtype, length, dec=0, varying=False, dim=0):
    dt = clean_val(dtype) or "A"
    if varying and dt in ("A", "CHAR"):
        dt = "VARCHAR"
    if dt in ("CHAR", "CHARACTER"):
        dt = "A"
    elif dt in ("PACKED", "DECIMAL", "DEC"):
        dt = "P"
    elif dt in ("ZONED", "NUMERIC"):
        dt = "S"
    elif dt in ("INT", "INTEGER", "SMALLINT", "BIGINT"):
        dt = "I"
    elif dt in ("UNS",):
        dt = "U"
    elif dt in ("IND",):
        dt = "N"

    if dt in ("P", "S", "B"):
        base = f"{dt}({length},{dec})"
    elif dt in ("N", "D", "T", "Z", "DATE", "TIME", "TIMESTAMP", "POINTER", "*"):
        base = f"{dt}({length})" if length else dt
    else:
        base = f"{dt}({length})" if length else dt

    if dim and dim > 1:
        base += f" [{dim}]"
    return base


def sql_type_to_rpg_and_len(sql_type, raw_len):
    st = clean_val(sql_type)
    try:
        ln = int(raw_len or 0)
    except Exception:
        ln = 0

    if st == "SMALLINT":
        return "I", 5
    if st in ("INTEGER", "INT"):
        return "I", 10
    if st == "BIGINT":
        return "I", 20

    mapping = {
        "CHAR": ("A", ln), "CHARACTER": ("A", ln), "VARCHAR": ("VARCHAR", ln), "CLOB": ("A", ln),
        "DECIMAL": ("P", ln), "DEC": ("P", ln), "NUMERIC": ("S", ln),
        "DATE": ("D", ln), "TIME": ("T", ln), "TIMESTMP": ("Z", ln), "TIMESTAMP": ("Z", ln),
        "FLOAT": ("F", ln), "REAL": ("F", 4), "DOUBLE": ("F", 8), "DECFLOAT": ("F", 8),
        "BINARY": ("A", ln), "VARBIN": ("VARCHAR", ln), "VARBINARY": ("VARCHAR", ln),
        "GRAPHIC": ("G", ln), "VARGRAPHIC": ("VARGRAPH", ln), "VARG": ("VARGRAPH", ln), "DBCLOB": ("G", ln),
    }
    if st in mapping:
        return mapping[st]
    return (st[:1] if st else "A"), ln


def _ds_query_syscolumns_safe(cursor, where_sql, order_sql="", fetch_first=0):
    """Query QSYS2.SYSCOLUMNS yang aman terhadap CCSID 65535 (SQL0332)."""
    ff_clause = f" FETCH FIRST {fetch_first} ROWS ONLY" if fetch_first > 0 else ""
    sql_full = (
        "SELECT SYSTEM_TABLE_SCHEMA, SYSTEM_TABLE_NAME, TABLE_NAME, "
        "ORDINAL_POSITION, SYSTEM_COLUMN_NAME, COLUMN_NAME, DATA_TYPE, "
        "LENGTH, NUMERIC_SCALE, COLUMN_TEXT, COLUMN_HEADING "
        f"FROM QSYS2.SYSCOLUMNS WHERE {where_sql}{order_sql}{ff_clause}"
    )
    try:
        cursor.execute(sql_full)
        return cursor.fetchall(), ""
    except Exception as e1:
        _check_conn_error(e1)
        sql_min = (
            "SELECT SYSTEM_TABLE_SCHEMA, SYSTEM_TABLE_NAME, SYSTEM_TABLE_NAME, "
            "ORDINAL_POSITION, SYSTEM_COLUMN_NAME, SYSTEM_COLUMN_NAME, DATA_TYPE, "
            "LENGTH, NUMERIC_SCALE, '', '' "
            f"FROM QSYS2.SYSCOLUMNS WHERE {where_sql}{order_sql}{ff_clause}"
        )
        try:
            cursor.execute(sql_min)
            return cursor.fetchall(), ""
        except Exception as e2:
            _check_conn_error(e2)
            return [], str(e2)


def _ds_store_syscolumns_rows(ds_store, rows, rcd_fmt_hints):
    grouped = defaultdict(list)
    for r in rows:
        schema_lb = clean_val(r[0])
        tbl_nm = clean_val(r[1])
        if schema_lb and tbl_nm:
            grouped[(schema_lb, tbl_nm)].append(r)

    loaded_files = 0
    loaded_fields = 0

    for (schema_lb, t_nm), t_rows in grouped.items():
        if (schema_lb, t_nm) in ds_store.pf_fields_by_name:
            continue
        parsed_flds = []
        sql_tbl_nm = ""
        for r in t_rows:
            sql_tbl_nm = clean_val(r[2]) or t_nm
            sys_col = clean_val(r[4])
            sql_col = clean_val(r[5])
            rpg_dt, rpg_ln = sql_type_to_rpg_and_len(r[6], r[7])
            desc_txt = clean_text(r[9]).strip() or clean_text(r[10]).strip()
            fld = {
                "seq": int(r[3] or 0),
                "name": sys_col or sql_col,
                "data_type": rpg_dt,
                "length": rpg_ln,
                "scale": int(r[8] or 0),
                "desc": desc_txt,
                "source_file": f"{schema_lb}/{t_nm}",
            }
            parsed_flds.append(fld)
            if sys_col and sys_col not in ds_store.pf_cols_by_colname:
                ds_store.pf_cols_by_colname[sys_col] = fld
            if sql_col and sql_col not in ds_store.pf_cols_by_colname:
                ds_store.pf_cols_by_colname[sql_col] = fld

        parsed_flds.sort(key=lambda x: x["seq"])
        ds_store.pf_fields_by_name[(schema_lb, t_nm)] = parsed_flds
        ds_store._register_known_lib(schema_lb)
        if sql_tbl_nm:
            ds_store.pf_fields_by_fmt[(schema_lb, sql_tbl_nm)] = parsed_flds

        for rf in rcd_fmt_hints.get((schema_lb, t_nm), set()) | rcd_fmt_hints.get(("", t_nm), set()):
            if (schema_lb, rf) not in ds_store.pf_fields_by_fmt:
                ds_store.pf_fields_by_fmt[(schema_lb, rf)] = parsed_flds

        loaded_files += 1
        loaded_fields += len(parsed_flds)

    return loaded_files, loaded_fields


def ds_batch_load_syscolumns_direct(conn, ds_store, file_entries, scope_libs, job_libl=None):
    """Tarik batch field dari daftar PF/LF langsung lewat QSYS2.SYSCOLUMNS ke DSSpecStore (RAM sesi)."""
    if conn is None or not file_entries:
        return 0, 0

    by_explicit_lib = defaultdict(set)
    libl_files = set()
    rcd_fmt_hints = defaultdict(set)

    for e in file_entries:
        fl = sanitize_sysname(e.get("file", ""))
        lb = sanitize_sysname(e.get("lib", "")) if e.get("lib") else ""
        rf = sanitize_sysname(e.get("rcd_fmt", "")) if e.get("rcd_fmt") else ""
        if not fl:
            continue
        if rf:
            rcd_fmt_hints[(lb, fl)].add(rf)
        if lb:
            if (lb, fl) not in ds_store.pf_fields_by_name:
                by_explicit_lib[lb].add(fl)
        else:
            if not ds_store.lookup_pf_fields(fl, scope_libs, job_libl=job_libl):
                libl_files.add(fl)

    cursor = conn.cursor()
    total_files = 0
    total_fields = 0

    try:
        for schema_lb, fl_set in sorted(by_explicit_lib.items()):
            fl_list = sorted(fl_set)
            for i in range(0, len(fl_list), 50):
                chunk = fl_list[i:i + 50]
                in_tbls = ", ".join(f"'{t}'" for t in chunk)
                rows, err = _ds_query_syscolumns_safe(
                    cursor,
                    f"SYSTEM_TABLE_SCHEMA = '{schema_lb}' AND SYSTEM_TABLE_NAME IN ({in_tbls})",
                    " ORDER BY SYSTEM_TABLE_NAME, ORDINAL_POSITION",
                )
                if err:
                    continue
                lf_cnt, fld_cnt = _ds_store_syscolumns_rows(ds_store, rows, rcd_fmt_hints)
                total_files += lf_cnt
                total_fields += fld_cnt

        if libl_files:
            valid_scope = [lb for lb in (scope_libs or []) if is_valid_ibmi_sysname(lb)]
            valid_job = [lb for lb in (job_libl or []) if is_valid_ibmi_sysname(lb)]
            priority_libs = list(dict.fromkeys(valid_scope + valid_job))
            remaining = sorted(libl_files)

            if priority_libs:
                in_libs = ", ".join(f"'{lb}'" for lb in priority_libs)
                for i in range(0, len(remaining), 50):
                    chunk = remaining[i:i + 50]
                    in_tbls = ", ".join(f"'{t}'" for t in chunk)
                    rows, err = _ds_query_syscolumns_safe(
                        cursor,
                        f"SYSTEM_TABLE_SCHEMA IN ({in_libs}) AND SYSTEM_TABLE_NAME IN ({in_tbls})",
                        " ORDER BY SYSTEM_TABLE_SCHEMA, SYSTEM_TABLE_NAME, ORDINAL_POSITION",
                    )
                    if err:
                        continue
                    rows.sort(
                        key=lambda r: (
                            priority_libs.index(clean_val(r[0])) if clean_val(r[0]) in priority_libs else 999,
                            clean_val(r[1]),
                            int(r[3] or 0),
                        )
                    )
                    chosen_schema = {}
                    filtered_rows = []
                    for r in rows:
                        sc_lb, tb_nm = clean_val(r[0]), clean_val(r[1])
                        if tb_nm not in chosen_schema:
                            chosen_schema[tb_nm] = sc_lb
                        if chosen_schema[tb_nm] == sc_lb:
                            filtered_rows.append(r)
                    lf_cnt, fld_cnt = _ds_store_syscolumns_rows(ds_store, filtered_rows, rcd_fmt_hints)
                    total_files += lf_cnt
                    total_fields += fld_cnt

            still_unloaded = [f for f in remaining if not ds_store.lookup_pf_fields(f, scope_libs, job_libl=job_libl)]
            for i in range(0, len(still_unloaded), 40):
                chunk = still_unloaded[i:i + 40]
                in_tbls = ", ".join(f"'{t}'" for t in chunk)
                rows, err = _ds_query_syscolumns_safe(
                    cursor,
                    f"SYSTEM_TABLE_NAME IN ({in_tbls}) AND SYSTEM_TABLE_SCHEMA NOT IN ({SYSTEM_SCHEMAS_EXCLUDE}) {_ARCAD_GENERATED_SCHEMA_SQL}",
                    " ORDER BY SYSTEM_TABLE_NAME, SYSTEM_TABLE_SCHEMA, ORDINAL_POSITION",
                )
                if err:
                    continue
                chosen_schema = {}
                filtered_rows = []
                for r in rows:
                    sc_lb, tb_nm = clean_val(r[0]), clean_val(r[1])
                    if tb_nm not in chosen_schema:
                        chosen_schema[tb_nm] = sc_lb
                    if chosen_schema[tb_nm] == sc_lb:
                        filtered_rows.append(r)
                lf_cnt, fld_cnt = _ds_store_syscolumns_rows(ds_store, filtered_rows, rcd_fmt_hints)
                total_files += lf_cnt
                total_fields += fld_cnt
    finally:
        _close_cursor_silent(cursor)

    return total_files, total_fields


def ds_sync_single_pf_dspffd_fallback(conn, ds_store, pf_or_fmt, scope_libs, job_libl=None, explicit_lib="", candidate_files=None):
    target = sanitize_sysname(pf_or_fmt)
    exp_lb = sanitize_sysname(explicit_lib) if (explicit_lib and not explicit_lib.startswith("*")) else ""
    valid_scope = [lb for lb in (scope_libs or []) if is_valid_ibmi_sysname(lb)]
    valid_job = [lb for lb in (job_libl or []) if is_valid_ibmi_sysname(lb)]
    search_libs = list(dict.fromkeys(([exp_lb] if exp_lb else []) + valid_scope + valid_job))
    if not target or conn is None:
        return False

    cursor = conn.cursor()
    file_targets = [target]
    for cf in (candidate_files or []):
        cf_s = sanitize_sysname(cf)
        if cf_s and cf_s not in file_targets:
            file_targets.append(cf_s)

    try:
        # Pra-resolusi library via SYSTABLES untuk menghindari ratusan perintah DSPFFD gagal
        resolved_pairs = []
        if search_libs and file_targets:
            try:
                in_lbs = ", ".join(f"'{lb}'" for lb in search_libs)
                in_fls = ", ".join(f"'{fl}'" for fl in file_targets[:40])
                cursor.execute(
                    "SELECT SYSTEM_TABLE_SCHEMA, SYSTEM_TABLE_NAME FROM QSYS2.SYSTABLES "
                    f"WHERE SYSTEM_TABLE_SCHEMA IN ({in_lbs}) AND SYSTEM_TABLE_NAME IN ({in_fls})"
                )
                st_rows = cursor.fetchall()
                st_rows.sort(key=lambda r: (
                    search_libs.index(clean_val(r[0])) if clean_val(r[0]) in search_libs else 999,
                    file_targets.index(clean_val(r[1])) if clean_val(r[1]) in file_targets else 999,
                ))
                resolved_pairs = [(clean_val(r[0]), clean_val(r[1])) for r in st_rows if clean_val(r[0]) and clean_val(r[1])]
            except Exception as e_st:
                _check_conn_error(e_st)

        probe_pairs = resolved_pairs if resolved_pairs else [(lb, fn) for fn in file_targets for lb in (list(search_libs) + ["*LIBL"])]
        for lb, file_nm in probe_pairs:
            try:
                drop_qtemp_object_silent(cursor, "QTEMP/TMPFFD")
                safe_qcmdexc(cursor, f"DSPFFD FILE({lb}/{file_nm}) OUTPUT(*OUTFILE) OUTFILE(QTEMP/TMPFFD)")
                cursor.execute(
                    "SELECT WHLIB, WHFILE, WHNAME, WHFLDE, WHFLDT, WHFLDB, WHFLDD, WHFLDP, WHFTXT FROM QTEMP.TMPFFD"
                )
                ffd = cursor.fetchall()
                if ffd:
                    chosen_lib = clean_val(ffd[0][0]) or (lb if lb != "*LIBL" else "LIBL")
                    pf_actual = clean_val(ffd[0][1]) or file_nm
                    parsed_flds = []
                    by_fmt = defaultdict(list)
                    for seq_i, fr in enumerate(ffd, 1):
                        ftyp = clean_val(fr[4])
                        fdig = int(fr[6] or 0)
                        flen = fdig if ftyp in ("P", "S", "B") and fdig > 0 else int(fr[5] or 0)
                        fld = {
                            "seq": seq_i,
                            "name": clean_val(fr[3]),
                            "data_type": ftyp or "A",
                            "length": flen,
                            "scale": int(fr[7] or 0),
                            "desc": clean_text(fr[8]).strip(),
                            "source_file": f"{chosen_lib}/{pf_actual}",
                        }
                        parsed_flds.append(fld)
                        if fld["name"] and fld["name"] not in ds_store.pf_cols_by_colname:
                            ds_store.pf_cols_by_colname[fld["name"]] = fld
                        fmt = clean_val(fr[2])
                        if fmt:
                            by_fmt[fmt].append(fld)

                    ds_store.pf_fields_by_name[(chosen_lib, pf_actual)] = parsed_flds
                    ds_store._register_known_lib(chosen_lib)
                    for fmt, flist in by_fmt.items():
                        ds_store.pf_fields_by_fmt[(chosen_lib, fmt)] = flist
                    if ds_store.lookup_pf_fields(target, search_libs, job_libl=job_libl, explicit_lib=exp_lb):
                        return True
                    break
            except Exception as e:
                _check_conn_error(e)
            finally:
                drop_qtemp_object_silent(cursor, "QTEMP/TMPFFD")
    finally:
        _close_cursor_silent(cursor)
    return False


def ds_sync_missing_columns_last_resort(conn, ds_store, col_names, scope_libs=None):
    if conn is None or not col_names:
        return
    targets = sorted({
        sanitize_colname(c) for c in col_names
        if is_valid_ibmi_colname(c)
        and clean_val(c) not in ds_store.pf_cols_by_colname
        and clean_val(c) not in ds_store.missing_cols
    })
    if not targets:
        return

    short_cols = [c for c in targets if len(c) <= 10]
    long_cols = [c for c in targets if len(c) > 10]
    valid_scope = [lb for lb in (scope_libs or []) if is_valid_ibmi_sysname(lb)]

    cursor = conn.cursor()
    try:
        def _ingest_rows(rows):
            for r in rows:
                schema_nm, table_nm = clean_val(r[0]), clean_val(r[1])
                sys_col, sql_col = clean_val(r[4]), clean_val(r[5])
                rpg_dt, rpg_ln = sql_type_to_rpg_and_len(r[6], r[7])
                desc_txt = clean_text(r[9]).strip() or clean_text(r[10]).strip()
                info = {
                    "name": sys_col or sql_col,
                    "data_type": rpg_dt,
                    "length": rpg_ln,
                    "scale": int(r[8] or 0),
                    "desc": desc_txt,
                    "source_file": f"{schema_nm}/{table_nm}",
                }
                if sys_col and sys_col not in ds_store.pf_cols_by_colname:
                    ds_store.pf_cols_by_colname[sys_col] = info
                if sql_col and sql_col not in ds_store.pf_cols_by_colname:
                    ds_store.pf_cols_by_colname[sql_col] = info

        for col_kind, col_list in (("SYSTEM_COLUMN_NAME", short_cols), ("COLUMN_NAME", long_cols)):
            for i in range(0, len(col_list), 40):
                chunk = col_list[i:i + 40]
                in_cols = ", ".join(f"'{c}'" for c in chunk)
                if valid_scope:
                    in_libs = ", ".join(f"'{lb}'" for lb in valid_scope)
                    rows_sc, _ = _ds_query_syscolumns_safe(
                        cursor,
                        f"{col_kind} IN ({in_cols}) AND SYSTEM_TABLE_SCHEMA IN ({in_libs})",
                    )
                    _ingest_rows(rows_sc)
                rem = [c for c in chunk if c not in ds_store.pf_cols_by_colname]
                if rem:
                    in_rem = ", ".join(f"'{c}'" for c in rem)
                    rows_all, _ = _ds_query_syscolumns_safe(
                        cursor,
                        f"{col_kind} IN ({in_rem}) AND SYSTEM_TABLE_SCHEMA NOT IN ({SYSTEM_SCHEMAS_EXCLUDE}) {_ARCAD_GENERATED_SCHEMA_SQL}",
                    )
                    _ingest_rows(rows_all)
                    for c in rem:
                        if c not in ds_store.pf_cols_by_colname:
                            ds_store.missing_cols.add(c)
    finally:
        _close_cursor_silent(cursor)


def preprocess_source_for_ds_ram(source_lines, source_id, scope_libs, conn, ram_cache, job_libl=None, visited=None):
    """Expand /COPY dan /INCLUDE di RAM (dengan sanitasi byte warna SEU via clean_text & recursion guard)."""
    active_stack = set(visited) if visited else set()
    if source_id and source_id in active_stack:
        return []
    if source_id:
        active_stack.add(source_id)

    output = []
    is_fully_free = _detect_implicit_col1_full_free(source_lines)
    in_free_block = False
    in_bc = False
    last_bc_close_idx = -1
    for i_bc, (_, r_bc) in enumerate(source_lines):
        if "*/" in r_bc:
            last_bc_close_idx = i_bc

    for idx_s, (seq_str, raw_code) in enumerate(source_lines):
        code = clean_text(raw_code)
        if _is_ctdata_marker(code):
            break
        if in_bc:
            cleaned_bc, in_bc, _ = _strip_block_comments_inline(code, True)
            if not cleaned_bc.strip():
                continue
            code = cleaned_bc
        up_strip = code.strip().upper()
        if _is_free_directive_col1(code):
            is_fully_free = True
            continue
        if not is_fully_free and _is_fixed_comment(code):
            continue
        if up_strip.startswith("//"):
            continue
        if "/*" in code and not up_strip.startswith("/"):
            code_no_lc, _ = _split_inline_comment(code)
            if "/*" in code_no_lc:
                cleaned_bc, bc_open, _ = _strip_block_comments_inline(code_no_lc, False, stop_at_line_comment=True)
                in_bc = bool(bc_open and last_bc_close_idx > idx_s)
                if not cleaned_bc.strip():
                    continue
                code = cleaned_bc
                up_strip = code.strip().upper()

        col7_up = code[6:].strip().upper() if (not is_fully_free and len(code) > 6) else up_strip
        dir_cand = col7_up if col7_up.startswith("/") else up_strip

        if dir_cand == "/FREE":
            in_free_block = True
            continue
        if dir_cand == "/END-FREE":
            in_free_block = False
            continue
        if dir_cand.startswith("/COPY") or dir_cand.startswith("/INCLUDE"):
            parsed = _parse_copy_directive(dir_cand)
            if parsed:
                cpy_lines, cpy_id = fetch_copybook_ram(
                    parsed[0], parsed[1], parsed[2], scope_libs, conn, ram_cache, job_libl=job_libl
                )
                if cpy_lines is not None:
                    output.extend(
                        preprocess_source_for_ds_ram(
                            cpy_lines, cpy_id, scope_libs, conn, ram_cache, job_libl=job_libl, visited=active_stack
                        )
                    )
            continue

        output.append({"seq": seq_str, "raw": code, "is_free_mode": is_fully_free or in_free_block, "is_fully_free": is_fully_free})
    return output


def _ds_is_fixed_spec_line(raw, is_free_mode):
    if is_free_mode or len(raw) < 6:
        return False, ""
    ch6 = raw[5].upper()
    if ch6 not in ("H", "F", "D", "I", "C", "O", "P"):
        return False, ""

    code_only, _ = _split_inline_comment(raw)
    s_up = code_only.strip().upper()
    if not s_up or s_up.endswith(";") or RE_FREE_LEADING_KW.match(s_up):
        return False, ""

    prefix5 = raw[:5]
    if prefix5.strip() == "" or prefix5[4] == " ":
        if RE_FREE_LEADING_KW.match(code_only[5:].strip().upper()):
            return False, ""
        return True, ch6

    padded = code_only[:80].ljust(80)
    if ch6 == "D":
        decl_type = padded[23:25].strip().upper()
        to_len = padded[32:39].strip()
        dtype_c = padded[39:40].strip().upper()
        kw_area = padded[42:80].strip()
        if (
            (len(raw) >= 7 and raw[6] == " ")
            or decl_type in ("DS", "S", "PI", "PR", "C")
            or to_len.isdigit()
            or bool(RE_SIGNED_INT.match(to_len))
            or dtype_c in ("A", "S", "P", "I", "U", "N", "D", "T", "Z", "B", "F", "G", "C", "*")
            or bool(kw_area)
            or padded[6:80].strip().endswith("...")
        ):
            return True, "D"
    elif ch6 in ("C", "F", "I", "H", "O", "P"):
        if len(raw) >= 7 and raw[6] in (" ", "L", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "N"):
            return True, ch6
    return False, ""


def _ds_extract_kw_arg(kw_upper, kw_name):
    m = re.search(rf"{IBMI_B_L}{kw_name}\s*\(([^)]+)\)", kw_upper)
    return m.group(1).strip() if m else ""


def _ds_parse_extname(kw_upper):
    arg = _ds_extract_kw_arg(kw_upper, "EXTNAME")
    if not arg:
        return None
    file_part = arg.split(":")[0].strip().strip("'\"")
    if "/" in file_part:
        lb, pf = [x.strip().strip("'\"") for x in file_part.split("/", 1)]
    else:
        lb, pf = "", file_part
    return (lb, pf) if pf else None


def _ds_parse_extname_fmt(kw_upper):
    arg = _ds_extract_kw_arg(kw_upper, "EXTNAME")
    if not arg or ":" not in arg:
        return ""
    parts = [p.strip().strip("'\"") for p in arg.split(":")]
    if len(parts) >= 2 and parts[1] and not parts[1].startswith("*"):
        return parts[1].upper()
    return ""


def _ds_parse_extfile(kw_upper):
    arg = _ds_extract_kw_arg(kw_upper, "EXTFILE")
    if not arg:
        return None
    raw = arg.strip()
    if not (raw.startswith("'") or raw.startswith('"')):
        return None
    file_part = raw.strip("'\"")
    if "/" in file_part:
        lb, pf = [x.strip().strip("'\"") for x in file_part.split("/", 1)]
    else:
        lb, pf = "", file_part
    return (lb, pf) if pf else None


def _ds_parse_prefix(kw_upper):
    arg = _ds_extract_kw_arg(kw_upper, "PREFIX")
    if not arg:
        return None
    parts = [p.strip() for p in arg.split(":", 1)]
    pref_str = parts[0].strip("'\"").upper()
    rep_cnt = int(parts[1]) if (len(parts) > 1 and parts[1].isdigit()) else 0
    return (pref_str, rep_cnt)


def _ds_apply_prefix(field_name, prefix_spec):
    if not prefix_spec or not field_name:
        return field_name
    pref_str, rep_cnt = prefix_spec
    if rep_cnt > 0:
        return f"{pref_str}{field_name[rep_cnt:]}"
    return f"{pref_str}{field_name}"


def _ds_parse_like(kw_upper):
    arg = _ds_extract_kw_arg(kw_upper, "LIKE")
    if not arg:
        return "", 0
    parts = [p.strip() for p in arg.split(":", 1)]
    ref_nm = parts[0].strip("'\"").upper()
    adj = 0
    if len(parts) > 1:
        m = re.match(r"^([+-]?\d+)$", parts[1].replace(" ", ""))
        if m:
            adj = int(m.group(1))
    return ref_nm, adj


def _ds_parse_free_type(clause_upper, constants=None):
    def _resolve_len_tok(tok):
        t = (tok or "").strip().upper()
        if t.isdigit():
            return int(t)
        if constants and t in constants and str(constants[t]).isdigit():
            return int(constants[t])
        return 0

    patterns = [
        (rf"{IBMI_B_L}VARCHAR\s*\(\s*([A-Z0-9#@$_]+)(?:\s*:\s*(\d+))?", "VARCHAR", True),
        (rf"{IBMI_B_L}CHAR\s*\(\s*([A-Z0-9#@$_]+)", "A", False),
        (rf"{IBMI_B_L}PACKED\s*\(\s*(\d+)(?:\s*:\s*(\d+))?", "P", False),
        (rf"{IBMI_B_L}ZONED\s*\(\s*(\d+)(?:\s*:\s*(\d+))?", "S", False),
        (rf"{IBMI_B_L}BINDEC\s*\(\s*(\d+)(?:\s*:\s*(\d+))?", "B", False),
        (rf"{IBMI_B_L}INT\s*\(\s*(\d+)", "I", False),
        (rf"{IBMI_B_L}UNS\s*\(\s*(\d+)", "U", False),
        (rf"{IBMI_B_L}FLOAT\s*\(\s*(\d+)", "F", False),
        (rf"{IBMI_B_L}UCS2\s*\(\s*([A-Z0-9#@$_]+)", "C", False),
        (rf"{IBMI_B_L}VARUCS2\s*\(\s*([A-Z0-9#@$_]+)(?:\s*:\s*(\d+))?", "VARUCS2", True),
        (rf"{IBMI_B_L}GRAPH\s*\(\s*([A-Z0-9#@$_]+)", "G", False),
        (rf"{IBMI_B_L}VARGRAPH\s*\(\s*([A-Z0-9#@$_]+)(?:\s*:\s*(\d+))?", "VARGRAPH", True),
    ]
    for rx, dt, is_var in patterns:
        m = re.search(rx, clause_upper)
        if m:
            ln = _resolve_len_tok(m.group(1))
            if ln == 0 and m.group(1).isdigit():
                ln = int(m.group(1))
            dec = int(m.group(2)) if (not is_var and m.lastindex and m.lastindex >= 2 and m.group(2)) else 0
            return dt, ln, dec, is_var
    if re.search(rf"{IBMI_B_L}IND{IBMI_B_R}", clause_upper):
        return "N", 1, 0, False
    if re.search(rf"{IBMI_B_L}TIMESTAMP{IBMI_B_R}", clause_upper):
        return "Z", 26, 0, False
    if re.search(rf"{IBMI_B_L}DATE{IBMI_B_R}", clause_upper):
        return "D", 10, 0, False
    if re.search(rf"{IBMI_B_L}TIME{IBMI_B_R}", clause_upper):
        return "T", 8, 0, False
    if re.search(rf"{IBMI_B_L}POINTER{IBMI_B_R}", clause_upper):
        return "*", 16, 0, False
    return "", 0, 0, False


@lru_cache(maxsize=4096)
def _ds_parse_kw_common(kw_raw):
    kw_upper = (kw_raw or "").upper()
    like_ref, like_adj = _ds_parse_like(kw_upper)
    dim_arg = _ds_extract_kw_arg(kw_upper, "DIM")
    m_dim = re.search(r"(\d+)", dim_arg) if dim_arg else None
    occ_arg = _ds_extract_kw_arg(kw_upper, "OCCURS")
    m_occ = re.search(r"(\d+)", occ_arg) if occ_arg else None
    len_arg = _ds_extract_kw_arg(kw_upper, "LEN")
    pos_arg = _ds_extract_kw_arg(kw_upper, "POS")
    samepos_arg = _ds_extract_kw_arg(kw_upper, "SAMEPOS")
    ov_arg = _ds_extract_kw_arg(kw_upper, "OVERLAY")
    ov_parts = [p.strip() for p in ov_arg.split(":")] if ov_arg else []
    lr_arg = _ds_extract_kw_arg(kw_upper, "LIKEREC")
    m_var = re.search(rf"{IBMI_B_L}VARYING(?:\s*\(\s*(2|4)\s*\))?{IBMI_B_R}", kw_upper)
    m_vpfx = re.search(rf"{IBMI_B_L}(?:VARCHAR|VARUCS2|VARGRAPH)\s*\([^:)]+:\s*(2|4)\s*\)", kw_upper)
    v_prefix = int(m_vpfx.group(1)) if m_vpfx else (int(m_var.group(1)) if (m_var and m_var.group(1)) else 0)

    return {
        "like": like_ref,
        "like_adj": like_adj,
        "likeds": _ds_extract_kw_arg(kw_upper, "LIKEDS").strip().upper(),
        "extname": _ds_parse_extname(kw_upper),
        "extname_fmt": _ds_parse_extname_fmt(kw_upper),
        "likerec": lr_arg.split(":")[0].strip().strip("'\"").upper() if lr_arg else "",
        "prefix": _ds_parse_prefix(kw_upper),
        "dim": int(m_dim.group(1)) if m_dim else 0,
        "dim_sym": dim_arg.strip().upper() if (dim_arg and not m_dim) else "",
        "occurs": int(m_occ.group(1)) if m_occ else 0,
        "explicit_len": int(len_arg) if (len_arg and len_arg.isdigit()) else 0,
        "explicit_len_sym": len_arg.strip().upper() if (len_arg and not len_arg.isdigit()) else "",
        "pos": int(pos_arg) if (pos_arg and pos_arg.isdigit()) else 0,
        "samepos": samepos_arg.strip().upper() if samepos_arg else "",
        "varying": bool(m_var),
        "varying_prefix": v_prefix,
        "overlay_target": ov_parts[0].upper() if ov_parts else "",
        "overlay_pos": ov_parts[1].upper() if len(ov_parts) > 1 else "",
    }


class MiniDSParser:
    """
    Parser Data Structure RPGLE/RPG III (Fixed, Hybrid, Full-Free) dengan Lazy On-Demand:
    - Isolasi penuh ke DSSpecStore milik ClientSession (aman Multi-User LAN).
    - Otomatis menyembunyikan base field overlay (is_overlaid_parent) dari spek & JSON.
    - Memanfaatkan ulang hasil DSPPGMREF dari Flow Reader bila sudah tersedia.
    """

    def __init__(self, preproc_lines, scope_libs, ds_store, conn=None, pgm_lib="", pgm_name="", prog_label="", job_libl=None, pgmref=None, ram_cache=None):
        self.lines = preproc_lines
        self.scope_libs = list(scope_libs or [])
        self.ds_store = ds_store
        self.conn = conn
        self.pgm_lib = pgm_lib
        self.pgm_name = pgm_name
        self.prog_label = prog_label or f"{pgm_lib}/{pgm_name}".strip("/")
        self.job_libl = list(job_libl or [])
        self.pgmref = pgmref if isinstance(pgmref, dict) else None
        self.ram_cache = ram_cache if ram_cache is not None else {}

        self.scalars = {}
        self.constants = {}
        self.ds_defs = {}
        self.nested_ds_defs = {}
        self.declared_files = []
        self.fspec_pf_fields = {}
        self._subfields_by_name = {}
        self._dsppgmref_loaded = False

    def _build_subfield_index(self):
        idx_map = {}
        for ds in list(self.ds_defs.values()) + list(self.nested_ds_defs.values()):
            for sf in ds["fields"]:
                nm = sf.get("name")
                if nm:
                    idx_map.setdefault(nm, []).append(sf)
        self._subfields_by_name = idx_map

    def parse_local_only(self):
        try:
            self._parse_lines()
            self._rename_unnamed_ds()
            self._build_subfield_index()
            for sc in self.scalars.values():
                if not self._field_needs_external(sc):
                    self._resolve_field(sc)
            for ds in list(self.ds_defs.values()) + list(self.nested_ds_defs.values()):
                ext_files, lr_tgts, unres_refs = self._collect_ds_external_needs(ds)
                if ext_files or lr_tgts or unres_refs:
                    ds["needs_db"] = True
                    ds["resolved"] = False
                else:
                    ds["needs_db"] = False
                    self._resolve_ds(ds)
        finally:
            self.lines = []

    def _make_ds(self, name, kw_up, seq, ds_flag="", is_unnamed=False, is_ext_ds=False):
        return {
            "name": name, "raw_kw": kw_up.upper(), "seq": seq,
            "ds_flag": ds_flag, "is_unnamed": is_unnamed, "is_ext_ds": is_ext_ds,
            "fields": [], "dim": 0, "occurs": 0, "explicit_len": 0,
            "resolved": False, "needs_db": False, "total_length": 0,
        }

    def _make_fixed_field(self, name, from_pos, to_len, dtype_c, dec_c, kw_up, desc=""):
        f_pos = int(from_pos) if from_pos.isdigit() else 0
        dec_val = int(dec_c) if dec_c.isdigit() else 0

        len_adj = 0
        t_val = 0
        if RE_SIGNED_INT.match(to_len):
            len_adj = int(to_len)
        elif to_len.isdigit():
            t_val = int(to_len)

        is_from_to = (f_pos > 0 and t_val >= f_pos)
        if is_from_to:
            byte_span = (t_val - f_pos) + 1
            t_pos = t_val
            dt = dtype_c if dtype_c else ("S" if dec_c.isdigit() else "A")
            display_ln = byte_span_to_display_length(dt, byte_span)
        else:
            byte_span = 0
            t_pos = 0
            display_ln = t_val
            dt = dtype_c if dtype_c else (("S" if dec_c.isdigit() else "A") if display_ln > 0 else "")

        return {
            "name": name,
            "dtype": dt,
            "length": display_ln,
            "dec": dec_val,
            "from_pos": f_pos,
            "to_pos": t_pos,
            "is_from_to": is_from_to,
            "explicit_byte_len": byte_span,
            "len_adj": len_adj,
            "raw_kw": kw_up.upper(),
            "desc": desc,
        }

    def _register_declared_file(self, fname, kw_up=""):
        fn = sanitize_sysname(fname)
        if not fn:
            return None
        entry = {"file": fn, "raw_kw": kw_up.upper()}
        self.declared_files.append(entry)
        return entry

    def _parse_lines(self):
        cur_fixed_ds = None
        cur_fixed_i_ds = None
        pending_d_name = ""
        last_d_entry = None
        last_f_entry = None
        in_block_comment = False

        free_buf = ""
        free_note = ""
        free_seq = ""
        free_ds_stack = []

        def flush_free(stmt_orig, note_txt, seq_s):
            stmt = stmt_orig.strip().rstrip(";").strip()
            if not stmt:
                return
            up = stmt.upper()
            if free_ds_stack and re.match(
                r"^(?:DCL-PI|DCL-PR|DCL-S|DCL-F|DCL-C|DCL-PROC|END-PROC|EXEC\s+SQL|BEGSR)\b", up
            ):
                free_ds_stack.clear()

            if re.match(r"^DCL-F\b", up):
                m_f = re.match(rf"^DCL-F\s+({IBMI_IDENT}){IBMI_B_R}(.*)$", up)
                if m_f:
                    self._register_declared_file(m_f.group(1), m_f.group(2).strip())
                return

            if re.match(r"^DCL-DS\b", up):
                m = re.match(rf"^DCL-DS\s+({IBMI_IDENT}|\*N){IBMI_B_R}(.*)$", up)
                if not m:
                    return
                raw_nm, rest = m.group(1), m.group(2).strip()
                is_psds = bool(re.search(r"\bPSDS\b", rest))
                is_ext = bool(re.search(r"\bEXT\b", rest))
                is_un = (raw_nm == "*N")
                ds_nm = re.sub(r"\s+", "", raw_nm) if not is_un else (
                    f"PSDS_{seq_s}" if is_psds else f"UNNAMED_DS_{seq_s}"
                )
                self_close = bool(re.search(r"\b(?:LIKEDS|LIKEREC)\s*\(", rest) or re.search(r"\bEND-DS\b", rest))
                rest_clean = re.sub(r"\bEND-DS\b", "", rest).strip()
                ds_obj = self._make_ds(
                    ds_nm, rest_clean, seq_s, ds_flag=("S" if is_psds else ""), is_unnamed=is_un, is_ext_ds=is_ext
                )
                if free_ds_stack:
                    parent = free_ds_stack[-1]
                    self.nested_ds_defs[f"{parent['name']}.{ds_nm}"] = ds_obj
                    parent["fields"].append({
                        "name": ds_nm, "dtype": "DS", "length": 0, "dec": 0,
                        "from_pos": 0, "to_pos": 0, "is_from_to": False,
                        "explicit_byte_len": 0, "len_adj": 0,
                        "raw_kw": rest_clean, "desc": note_txt, "nested_ds_obj": ds_obj,
                    })
                else:
                    self.ds_defs[ds_nm] = ds_obj
                if not self_close:
                    free_ds_stack.append(ds_obj)
                return

            if re.match(r"^END-DS\b", up):
                if free_ds_stack:
                    free_ds_stack.pop()
                return

            if free_ds_stack:
                cleaned = re.sub(r"^DCL-SUBF\s+", "", up)
                m = re.match(rf"^({IBMI_IDENT}|\*N)\s+(.+)$", cleaned)
                if m:
                    fn = re.sub(r"\s+", "", m.group(1))
                    if fn == "*N":
                        fn = f"FILLER_{seq_s}"
                    clause = m.group(2).strip()
                    dt, ln, dec, is_var = _ds_parse_free_type(clause, self.constants)
                    free_ds_stack[-1]["fields"].append({
                        "name": fn, "dtype": dt, "length": ln, "dec": dec,
                        "varying_free": is_var, "from_pos": 0, "to_pos": 0,
                        "is_from_to": False, "explicit_byte_len": 0, "len_adj": 0,
                        "raw_kw": clause, "desc": note_txt,
                    })
                return

            if re.match(rf"^DCL-C{IBMI_B_R}", up):
                m_c = re.match(rf"^DCL-C\s+({IBMI_IDENT}){IBMI_B_R}\s+(?:CONST\s*\(\s*)?(\d+)", up)
                if m_c:
                    self.constants[m_c.group(1)] = int(m_c.group(2))
                return

            if re.match(r"^DCL-S\b", up):
                m = re.match(rf"^DCL-S\s+({IBMI_IDENT}){IBMI_B_R}\s+(.+)$", up)
                if m:
                    fn = re.sub(r"\s+", "", m.group(1))
                    clause = m.group(2).strip()
                    dt, ln, dec, is_var = _ds_parse_free_type(clause, self.constants)
                    self.scalars[fn] = {
                        "name": fn, "dtype": dt, "length": ln, "dec": dec,
                        "varying_free": is_var, "from_pos": 0, "to_pos": 0,
                        "is_from_to": False, "explicit_byte_len": 0, "len_adj": 0,
                        "raw_kw": clause, "desc": note_txt,
                    }

        last_bc_close_idx = -1
        for i_bc, x_bc in enumerate(self.lines):
            if "*/" in x_bc.get("raw", ""):
                last_bc_close_idx = i_bc

        for item_idx, item in enumerate(self.lines):
            seq = item["seq"]
            raw = item["raw"]
            is_free = item["is_free_mode"]

            if not raw or not raw.strip():
                continue
            st_all = raw.strip()
            if in_block_comment:
                cleaned_bc, in_block_comment, _ = _strip_block_comments_inline(raw, True)
                if not cleaned_bc.strip():
                    continue
                raw = cleaned_bc
                st_all = raw.strip()
            if not is_free and _is_fixed_comment(raw):
                continue
            if not is_free and (len(raw) <= 5 or raw[5:].strip() == ""):
                continue

            after5 = raw[5:].strip() if (not is_free and len(raw) > 5) else st_all
            after6 = raw[6:].strip() if (not is_free and len(raw) > 6) else st_all

            if (
                st_all.startswith(("//", "--"))
                or after5.startswith(("//", "--"))
                or after6.startswith(("//", "--"))
            ):
                continue
            if "/*" in st_all:
                raw_no_lc, _ = _split_inline_comment(raw)
                if "/*" in raw_no_lc:
                    cleaned_bc, bc_open, _ = _strip_block_comments_inline(raw_no_lc, False, stop_at_line_comment=True)
                    in_block_comment = bool(bc_open and last_bc_close_idx > item_idx)
                    if not cleaned_bc.strip() or (not is_free and len(cleaned_bc) > 5 and not cleaned_bc[5:].strip()):
                        continue
                    raw = cleaned_bc
                    st_all = raw.strip()
                    after5 = raw[5:].strip() if (not is_free and len(raw) > 5) else st_all
                    after6 = raw[6:].strip() if (not is_free and len(raw) > 6) else st_all
            if not is_free and raw[5].upper() in (" ", "D", "C", "F", "I", "H", "O", "P") and after6.startswith("*"):
                continue
            if (
                st_all.upper().startswith(DS_COMPILER_DIRECTIVES)
                or after5.upper().startswith(DS_COMPILER_DIRECTIVES)
                or after6.upper().startswith(DS_COMPILER_DIRECTIVES)
            ):
                continue

            is_fixed, spec_ch = _ds_is_fixed_spec_line(raw, is_free)
            if is_fixed:
                if free_buf.strip():
                    flush_free(free_buf, free_note, free_seq)
                    free_buf, free_note = "", ""

                code_part, inline_note = _split_inline_comment(raw)
                code_line = code_part.rstrip()
                if not code_line.strip():
                    continue
                field_note = inline_note.strip() or (code_line[80:].strip() if len(code_line) > 80 else "")
                padded = code_line[:80].ljust(80)

                if spec_ch == "F":
                    cur_fixed_ds = None
                    cur_fixed_i_ds = None
                    last_d_entry = None
                    f_nm = re.sub(r"\s+", "", padded[6:16]).upper()
                    f_kw = padded[42:80].strip().upper()
                    if f_nm:
                        last_f_entry = self._register_declared_file(f_nm, f_kw)
                    elif f_kw and last_f_entry is not None:
                        last_f_entry["raw_kw"] = (last_f_entry["raw_kw"] + " " + f_kw).strip()
                    continue

                last_f_entry = None

                if spec_ch == "D":
                    cur_fixed_i_ds = None
                    if padded[6:80].strip() == "":
                        continue

                    full_span = padded[6:80].strip()
                    if full_span.endswith("...") and "'" not in full_span and "(" not in full_span:
                        pending_d_name += re.sub(r"\s+", "", full_span[:-3]).upper()
                        continue

                    decl_type = padded[23:25].strip().upper()
                    from_pos = padded[25:32].strip()
                    to_len = padded[32:39].strip()
                    dtype_c = padded[39:40].strip().upper()
                    dec_c = padded[40:42].strip()
                    kw_area = padded[42:80].strip()

                    ds_flag = ""
                    is_ext_ds = False
                    clean_nm = ""

                    m_shift_ds = re.match(
                        rf"^\s*({IBMI_IDENT})\s+(?:([ESU])\s+)?DS(?:\s+(.*))?$",
                        padded[6:80],
                        re.IGNORECASE,
                    )
                    if decl_type == "DS":
                        name_slice = padded[6:23]
                        if padded[22].upper() in ("S", "U") and padded[21].upper() in (" ", "E"):
                            ds_flag = padded[22].upper()
                            name_slice = padded[6:22]
                        if len(name_slice) >= 16 and padded[21].upper() == "E" and padded[20] in (" ", "E"):
                            is_ext_ds = True
                            name_slice = padded[6:21]
                        clean_nm = re.sub(r"\s+", "", name_slice).upper()
                    elif m_shift_ds and decl_type not in ("S", "PI", "PR", "C"):
                        clean_nm = re.sub(r"\s+", "", m_shift_ds.group(1)).upper()
                        f_ch = (m_shift_ds.group(2) or "").upper()
                        if f_ch == "E":
                            is_ext_ds = True
                        elif f_ch in ("S", "U"):
                            ds_flag = f_ch
                        decl_type = "DS"
                        kw_area = (m_shift_ds.group(3) or "").strip()
                    else:
                        clean_nm = re.sub(r"\s+", "", padded[6:23]).upper()

                    if (
                        not pending_d_name and not clean_nm and not decl_type
                        and not from_pos and not to_len and not dtype_c
                        and kw_area and last_d_entry is not None
                    ):
                        last_d_entry["raw_kw"] = (last_d_entry["raw_kw"] + " " + kw_area.upper()).strip()
                        if field_note and not last_d_entry.get("desc"):
                            last_d_entry["desc"] = field_note
                        continue

                    fld_name = re.sub(r"\s+", "", pending_d_name + clean_nm).upper()
                    pending_d_name = ""

                    if decl_type == "DS":
                        is_un = not bool(fld_name)
                        if fld_name:
                            ds_nm = fld_name
                        elif ds_flag == "S":
                            ds_nm = f"PSDS_{seq}"
                        elif ds_flag == "U":
                            ds_nm = f"UDS_{seq}"
                        else:
                            ds_nm = f"UNNAMED_DS_{seq}"
                        ds_obj = self._make_ds(
                            ds_nm, kw_area.upper(), seq, ds_flag=ds_flag, is_unnamed=is_un, is_ext_ds=is_ext_ds
                        )
                        self.ds_defs[ds_nm] = ds_obj
                        cur_fixed_ds = ds_obj
                        last_d_entry = ds_obj
                    elif decl_type == "S":
                        cur_fixed_ds = None
                        f_obj = self._make_fixed_field(
                            fld_name, from_pos, to_len, dtype_c, dec_c, kw_area.upper(), desc=field_note
                        )
                        if fld_name:
                            self.scalars[fld_name] = f_obj
                        last_d_entry = f_obj
                    elif decl_type == "C":
                        cur_fixed_ds = None
                        last_d_entry = None
                        if fld_name:
                            m_fc = re.search(rf"{IBMI_B_L}CONST\s*\(\s*(\d+)\s*\)", kw_area.upper())
                            if m_fc:
                                self.constants[fld_name] = int(m_fc.group(1))
                    elif decl_type in ("PI", "PR"):
                        cur_fixed_ds = None
                        last_d_entry = None
                    elif decl_type == "" and cur_fixed_ds is not None:
                        eff_nm = fld_name if fld_name else (f"FILLER_{seq}" if (from_pos or to_len or kw_area) else "")
                        if eff_nm or from_pos or to_len or kw_area:
                            f_obj = self._make_fixed_field(
                                eff_nm, from_pos, to_len, dtype_c, dec_c, kw_area.upper(), desc=field_note
                            )
                            cur_fixed_ds["fields"].append(f_obj)
                            last_d_entry = f_obj

                elif spec_ch == "I":
                    cur_fixed_ds = None
                    last_d_entry = None
                    if padded[6:80].strip() == "":
                        continue
                    i_ds_nm = re.sub(r"\s+", "", padded[6:12]).upper()
                    i_ext = padded[17:18].strip().upper()
                    i_ind = padded[18:20].strip().upper()
                    i_ext_f = padded[20:28].strip().upper()
                    i_fmt = padded[42:43].strip().upper()
                    i_from = padded[43:47].strip()
                    i_to = padded[47:51].strip()
                    i_dec = padded[51:52].strip()
                    i_fld = re.sub(r"\s+", "", padded[52:58]).upper()
                    if i_ind == "DS":
                        ds_nm = i_ds_nm or f"UNNAMED_IDS_{seq}"
                        is_i_ext = (i_ext == "E")
                        kw_i = f"EXTNAME({i_ext_f})" if (is_i_ext and i_ext_f) else ""
                        ds_obj = self._make_ds(ds_nm, kw_i, seq, is_unnamed=(not bool(i_ds_nm)), is_ext_ds=is_i_ext)
                        self.ds_defs[ds_nm] = ds_obj
                        cur_fixed_i_ds = ds_obj
                    elif cur_fixed_i_ds is not None and (i_fld or (i_from.isdigit() and i_to.isdigit())):
                        dt_i = i_fmt if i_fmt in ("P", "B") else ("S" if i_dec.isdigit() else "A")
                        cur_fixed_i_ds["fields"].append(
                            self._make_fixed_field(i_fld or f"FILLER_{seq}", i_from, i_to, dt_i, i_dec, "", desc=field_note)
                        )
                    elif i_ds_nm and i_ind != "DS":
                        cur_fixed_i_ds = None
                else:
                    cur_fixed_ds = None
                    cur_fixed_i_ds = None
                    last_d_entry = None
                continue

            # Free-Format (v8.1: potong kolom 1-5 mod remark pada source non-**FREE jika col 6 spasi)
            raw_for_free = raw[5:] if (not item.get("is_fully_free") and _looks_like_non_free_mod_remark_prefix(raw)) else raw
            code_part, inline_note = _split_inline_comment(raw_for_free)
            code_clean = code_part.strip()
            if not code_clean:
                continue
            cur_fixed_ds = None
            cur_fixed_i_ds = None
            last_d_entry = None
            last_f_entry = None

            if not free_buf:
                free_seq = seq
            if inline_note.strip():
                free_note = (free_note + " " + inline_note.strip()).strip() if free_note else inline_note.strip()

            in_q = False
            seg_start = 0
            for i_c, ch in enumerate(code_clean):
                if ch == "'":
                    in_q = not in_q
                elif ch == ";" and not in_q:
                    free_buf = (free_buf + " " + code_clean[seg_start:i_c]).strip()
                    flush_free(free_buf, free_note, free_seq)
                    free_buf, free_note, free_seq = "", "", seq
                    seg_start = i_c + 1
            rem = code_clean[seg_start:].strip()
            if rem:
                free_buf = (free_buf + " " + rem).strip()

        if free_buf.strip():
            flush_free(free_buf, free_note, free_seq)

    def _rename_unnamed_ds(self):
        renamed = {}
        for ds_k, ds_obj in self.ds_defs.items():
            if ds_obj.get("is_unnamed") and not ds_obj.get("ds_flag"):
                first_f = next(
                    (f["name"] for f in ds_obj["fields"] if f.get("name") and not f["name"].startswith("FILLER_")),
                    "",
                )
                if first_f:
                    new_nm = f"UNNAMED_{first_f}_{ds_obj['seq']}"
                    ds_obj["name"] = new_nm
                    renamed[new_nm] = ds_obj
                    continue
            renamed[ds_k] = ds_obj
        self.ds_defs = renamed

    def _lookup_ds_def(self, ref_name):
        nm = clean_val(ref_name)
        if not nm:
            return None
        return self.ds_defs.get(nm) or self.nested_ds_defs.get(nm)

    def _find_local_field_only(self, name, exclude_obj=None):
        nm = clean_val(name)
        if "." in nm:
            ds_part, fld_part = nm.split(".", 1)
            ref_ds = self._lookup_ds_def(ds_part)
            if ref_ds is not None:
                for sf in ref_ds["fields"]:
                    if sf.get("name") == fld_part and sf is not exclude_obj:
                        return sf
            return None

        if nm in self.scalars and self.scalars[nm] is not exclude_obj:
            return self.scalars[nm]

        cands = self._subfields_by_name.get(nm, ())
        if not cands and not self._subfields_by_name:
            cands = [
                sf
                for ds in list(self.ds_defs.values()) + list(self.nested_ds_defs.values())
                for sf in ds["fields"]
                if sf.get("name") == nm
            ]
        for sf in cands:
            if sf is not exclude_obj and sf.get("dtype"):
                return sf
        for sf in cands:
            if sf is not exclude_obj and sf.get("raw_kw"):
                sf_kw = _ds_parse_kw_common(sf.get("raw_kw", ""))
                if sf_kw["like"] and sf_kw["like"] != nm:
                    return sf
        return None

    def _trace_external_field_ref(self, f_obj, visited=None):
        if visited is None:
            visited = set()
        if f_obj.get("dtype") or f_obj.get("nested_ds_obj"):
            return None
        kw = _ds_parse_kw_common(f_obj.get("raw_kw", ""))
        if kw["likeds"]:
            return None

        ref_nm = kw["like"] or clean_val(f_obj.get("name", ""))
        if not ref_nm or ref_nm.startswith("FILLER_"):
            return None
        if ref_nm in visited:
            return None
        visited.add(ref_nm)

        loc = self._find_local_field_only(ref_nm, exclude_obj=f_obj)
        if loc is None:
            if "." in ref_nm:
                return None
            return ref_nm
        if loc.get("dtype"):
            return None
        return self._trace_external_field_ref(loc, visited)

    def _field_needs_external(self, f_obj):
        return self._trace_external_field_ref(f_obj) is not None

    def _collect_ds_external_needs(self, ds_obj, visited_ds=None):
        if visited_ds is None:
            visited_ds = set()
        if ds_obj["name"] in visited_ds:
            return [], [], set()
        visited_ds.add(ds_obj["name"])

        ext_files = []
        likerec_targets = []
        unresolved_refs = set()

        kw = _ds_parse_kw_common(ds_obj["raw_kw"])
        if kw["extname"]:
            ext_files.append((kw["extname"][0], kw["extname"][1], kw.get("extname_fmt", "")))
        elif ds_obj.get("is_ext_ds") and ds_obj.get("name") and not ds_obj.get("is_unnamed"):
            ext_files.append(("", ds_obj["name"], ""))
        if kw["likerec"]:
            likerec_targets.append(kw["likerec"])
        lds_top = self._lookup_ds_def(kw["likeds"]) if kw["likeds"] else None
        if lds_top is not None:
            ef, lr, ur = self._collect_ds_external_needs(lds_top, visited_ds)
            ext_files.extend(ef)
            likerec_targets.extend(lr)
            unresolved_refs.update(ur)

        for f in ds_obj["fields"]:
            if f.get("nested_ds_obj") is not None:
                ef, lr, ur = self._collect_ds_external_needs(f["nested_ds_obj"], visited_ds)
                ext_files.extend(ef)
                likerec_targets.extend(lr)
                unresolved_refs.update(ur)
                continue

            f_kw = _ds_parse_kw_common(f.get("raw_kw", ""))
            lds_f = self._lookup_ds_def(f_kw["likeds"]) if f_kw["likeds"] else None
            if lds_f is not None:
                ef, lr, ur = self._collect_ds_external_needs(lds_f, visited_ds)
                ext_files.extend(ef)
                likerec_targets.extend(lr)
                unresolved_refs.update(ur)
                continue

            if f_kw["like"] and "." in f_kw["like"]:
                ref_ds_nm = f_kw["like"].split(".", 1)[0]
                ref_ds_obj = self._lookup_ds_def(ref_ds_nm)
                if ref_ds_obj is not None:
                    ef, lr, ur = self._collect_ds_external_needs(ref_ds_obj, visited_ds)
                    ext_files.extend(ef)
                    likerec_targets.extend(lr)
                    unresolved_refs.update(ur)
                continue

            ext_ref = self._trace_external_field_ref(f)
            if ext_ref:
                unresolved_refs.add(ext_ref)

        return ext_files, likerec_targets, unresolved_refs

    def _index_fspec_pf_fields(self):
        for fentry in self.declared_files:
            f_kw = fentry.get("raw_kw", "")
            extf = _ds_parse_extfile(f_kw)
            exp_lb = extf[0] if extf else ""
            pf_nm = extf[1] if extf else fentry["file"]
            pref_spec = _ds_parse_prefix(f_kw)

            cols = self.ds_store.lookup_pf_fields(pf_nm, self.scope_libs, job_libl=self.job_libl, explicit_lib=exp_lb)
            for c in cols:
                if c["name"] not in self.fspec_pf_fields:
                    self.fspec_pf_fields[c["name"]] = c
                if pref_spec:
                    pref_nm = _ds_apply_prefix(c["name"], pref_spec)
                    if pref_nm not in self.fspec_pf_fields:
                        self.fspec_pf_fields[pref_nm] = c

    def _reset_ds_resolved_tree(self, ds_obj, visited=None):
        if visited is None:
            visited = set()
        if ds_obj["name"] in visited:
            return
        visited.add(ds_obj["name"])
        ds_obj["resolved"] = False
        kw = _ds_parse_kw_common(ds_obj["raw_kw"])
        lds_top = self._lookup_ds_def(kw["likeds"]) if kw["likeds"] else None
        if lds_top is not None:
            self._reset_ds_resolved_tree(lds_top, visited)
        for f in ds_obj["fields"]:
            if f.get("nested_ds_obj") is not None:
                self._reset_ds_resolved_tree(f["nested_ds_obj"], visited)
            f_kw = _ds_parse_kw_common(f.get("raw_kw", ""))
            lds_f = self._lookup_ds_def(f_kw["likeds"]) if f_kw["likeds"] else None
            if lds_f is not None:
                self._reset_ds_resolved_tree(lds_f, visited)

    def ensure_ds_resolved_on_demand(self, ds_obj, conn=None):
        eff_conn = conn if conn is not None else self.conn
        if ds_obj.get("resolved") and not ds_obj.get("needs_db"):
            return

        ext_files, likerec_targets, unresolved_refs = self._collect_ds_external_needs(ds_obj)

        if eff_conn is not None:
            missing_ext = [
                {"lib": lb, "file": fn, "rcd_fmt": rfmt}
                for (lb, fn, rfmt) in dict.fromkeys(ext_files)
                if not self.ds_store.lookup_pf_fields(fn, self.scope_libs, job_libl=self.job_libl, explicit_lib=lb)
            ]
            if missing_ext:
                ds_batch_load_syscolumns_direct(
                    eff_conn, self.ds_store, missing_ext, self.scope_libs, job_libl=self.job_libl
                )

            if likerec_targets:
                declared_names = [f["file"] for f in self.declared_files]
                for lr in dict.fromkeys(likerec_targets):
                    if not self.ds_store.lookup_pf_fields(lr, self.scope_libs, job_libl=self.job_libl):
                        ds_sync_single_pf_dspffd_fallback(
                            eff_conn, self.ds_store, lr, self.scope_libs,
                            job_libl=self.job_libl, candidate_files=declared_names
                        )

            self._index_fspec_pf_fields()

            still_unresolved = [
                ref for ref in sorted(unresolved_refs)
                if ref not in self.fspec_pf_fields and ref not in self.ds_store.pf_cols_by_colname
            ]

            if still_unresolved:
                if not self._dsppgmref_loaded:
                    self._dsppgmref_loaded = True
                    # Manfaatkan hasil DSPPGMREF dari Flow Reader bila sudah ada (0 query DSPPGMREF tambahan!)
                    if self.pgmref is None:
                        self.pgmref = fetch_pgmref_ram(
                            eff_conn, self.pgm_name, self.scope_libs, self.ram_cache,
                            explicit_lib=self.pgm_lib, job_libl=self.job_libl,
                        )

                    combined_files = []
                    seen_fn = set()
                    for fn, finfo in ((self.pgmref or {}).get("files") or {}).items():
                        if fn in ("QPRINT", "QSYSPRT", "QPPGMDMP", "QPJOBLOG"):
                            continue
                        lb = finfo.get("lib", "")
                        fmts = finfo.get("formats") or [""]
                        for rf in fmts:
                            key = (lb, fn, rf)
                            if key not in seen_fn:
                                seen_fn.add(key)
                                combined_files.append({"lib": lb, "file": fn, "rcd_fmt": rf})

                    for fentry in self.declared_files:
                        extf = _ds_parse_extfile(fentry.get("raw_kw", ""))
                        exp_lb = extf[0] if extf else ""
                        pf_nm = extf[1] if extf else fentry["file"]
                        if (exp_lb, pf_nm, "") not in seen_fn:
                            seen_fn.add((exp_lb, pf_nm, ""))
                            combined_files.append({"lib": exp_lb, "file": pf_nm, "rcd_fmt": ""})

                    if combined_files:
                        ds_batch_load_syscolumns_direct(
                            eff_conn, self.ds_store, combined_files, self.scope_libs, job_libl=self.job_libl
                        )
                    self._index_fspec_pf_fields()

                after_dsp_missing = [
                    ref for ref in still_unresolved
                    if ref not in self.fspec_pf_fields
                    and ref not in self.ds_store.pf_cols_by_colname
                    and ref not in self.ds_store.missing_cols
                ]
                if after_dsp_missing:
                    ds_sync_missing_columns_last_resort(eff_conn, self.ds_store, after_dsp_missing)

        for sc in self.scalars.values():
            if not sc.get("dtype"):
                self._resolve_field(sc)

        self._reset_ds_resolved_tree(ds_obj)
        self._resolve_ds(ds_obj)
        ds_obj["needs_db"] = False

    def _find_field_anywhere(self, name, exclude_obj=None):
        nm = clean_val(name)

        if "." in nm:
            ds_part, fld_part = nm.split(".", 1)
            ref_ds = self._lookup_ds_def(ds_part)
            if ref_ds is not None:
                if not ref_ds.get("resolved"):
                    self._resolve_ds(ref_ds)
                for sf in ref_ds["fields"]:
                    if sf.get("name") == fld_part and sf is not exclude_obj:
                        return sf

        if nm in self.scalars and self.scalars[nm] is not exclude_obj:
            sc = self.scalars[nm]
            sc_kw = _ds_parse_kw_common(sc.get("raw_kw", ""))
            if sc.get("dtype") or (sc_kw["like"] and sc_kw["like"] != nm):
                return sc

        cands = self._subfields_by_name.get(nm, ())
        if not cands and not self._subfields_by_name:
            cands = [
                sf
                for ds in list(self.ds_defs.values()) + list(self.nested_ds_defs.values())
                for sf in ds["fields"]
                if sf.get("name") == nm
            ]
        for sf in cands:
            if sf is not exclude_obj and sf.get("dtype"):
                return sf

        if nm in self.fspec_pf_fields:
            c = self.fspec_pf_fields[nm]
            return {
                "name": c["name"], "dtype": c["data_type"],
                "length": c["length"], "dec": c["scale"],
                "raw_kw": "", "desc": c["desc"],
            }

        if nm in self.ds_store.pf_cols_by_colname:
            c = self.ds_store.pf_cols_by_colname[nm]
            return {
                "name": c["name"], "dtype": c["data_type"],
                "length": c["length"], "dec": c["scale"],
                "raw_kw": "", "desc": c["desc"],
            }

        for cols in self.ds_store.pf_fields_by_name.values():
            for c in cols:
                if c["name"] == nm:
                    return {
                        "name": c["name"], "dtype": c["data_type"],
                        "length": c["length"], "dec": c["scale"],
                        "raw_kw": "", "desc": c["desc"],
                    }

        for sf in cands:
            if sf is not exclude_obj and sf.get("raw_kw"):
                sf_kw = _ds_parse_kw_common(sf.get("raw_kw", ""))
                if sf_kw["like"] and sf_kw["like"] != nm:
                    return sf

        return None

    def _resolve_field(self, f_obj, visited_like=None):
        if visited_like is None:
            visited_like = set()
        kw = _ds_parse_kw_common(f_obj.get("raw_kw", ""))
        dim_val = kw["dim"]
        if dim_val == 0 and kw.get("dim_sym"):
            sym = kw["dim_sym"]
            if sym in self.constants and str(self.constants[sym]).isdigit():
                dim_val = int(self.constants[sym])
        f_obj["dim"] = dim_val
        if f_obj.get("length", 0) == 0:
            if kw.get("explicit_len", 0) > 0:
                f_obj["length"] = kw["explicit_len"]
            elif kw.get("explicit_len_sym"):
                sym_l = kw["explicit_len_sym"]
                if sym_l in self.constants and str(self.constants[sym_l]).isdigit():
                    f_obj["length"] = int(self.constants[sym_l])
        f_obj["varying"] = bool(f_obj.get("varying_free") or kw["varying"])
        f_obj["varying_prefix"] = kw.get("varying_prefix", 0)
        f_obj["overlay_target"] = kw["overlay_target"]
        f_obj["overlay_pos"] = kw["overlay_pos"]
        f_obj["samepos"] = kw.get("samepos", "")
        if kw["pos"] > 0 and f_obj.get("from_pos", 0) == 0:
            f_obj["from_pos"] = kw["pos"]
        f_obj["likeds"] = kw["likeds"]

        if kw["like"] and not f_obj.get("dtype"):
            ref_nm = kw["like"].upper()
            if ref_nm not in visited_like:
                visited_like.add(ref_nm)
                ref_f = self._find_field_anywhere(ref_nm, exclude_obj=f_obj)
                if ref_f is not None:
                    self._resolve_field(ref_f, visited_like)
                    adj = f_obj.get("len_adj", 0) or kw["like_adj"]
                    base_len = ref_f.get("length", 0)
                    f_obj["dtype"] = ref_f.get("dtype", "A")
                    f_obj["length"] = max(1, base_len + adj) if (base_len > 0 and adj != 0) else base_len
                    f_obj["dec"] = ref_f.get("dec", 0)
                    f_obj["varying"] = f_obj["varying"] or ref_f.get("varying", False)
                    if not f_obj.get("desc") and ref_f.get("desc"):
                        f_obj["desc"] = ref_f["desc"]

        nm = f_obj.get("name", "")
        if not f_obj.get("dtype") and not f_obj["likeds"] and nm and nm not in visited_like:
            visited_like.add(nm)
            ref_f = self._find_field_anywhere(nm, exclude_obj=f_obj)
            if ref_f is not None:
                self._resolve_field(ref_f, visited_like)
                f_obj["dtype"] = ref_f.get("dtype", "")
                f_obj["length"] = ref_f.get("length", 0)
                f_obj["dec"] = ref_f.get("dec", 0)
                f_obj["varying"] = f_obj["varying"] or ref_f.get("varying", False)
                if not f_obj.get("varying_prefix") and ref_f.get("varying_prefix"):
                    f_obj["varying_prefix"] = ref_f["varying_prefix"]
                if not f_obj.get("desc") and ref_f.get("desc"):
                    f_obj["desc"] = ref_f["desc"]

    def _resolve_ds(self, ds_obj, visited_ds=None):
        if ds_obj["resolved"]:
            return ds_obj
        if visited_ds is None:
            visited_ds = set()
        if ds_obj["name"] in visited_ds:
            return ds_obj
        visited_ds.add(ds_obj["name"])

        kw = _ds_parse_kw_common(ds_obj["raw_kw"])
        ds_dim = kw["dim"]
        if ds_dim == 0 and kw.get("dim_sym"):
            sym = kw["dim_sym"]
            if sym in self.constants and str(self.constants[sym]).isdigit():
                ds_dim = int(self.constants[sym])
        ds_obj["dim"] = ds_dim
        ds_obj["occurs"] = kw["occurs"]
        exp_len = kw["explicit_len"]
        if exp_len == 0 and kw.get("explicit_len_sym"):
            sym_l = kw["explicit_len_sym"]
            if sym_l in self.constants and str(self.constants[sym_l]).isdigit():
                exp_len = int(self.constants[sym_l])
        ds_obj["explicit_len"] = exp_len
        prefix_spec = kw["prefix"]

        ext_exp_lb, ext_pf_tgt = "", ""
        if kw["extname"]:
            ext_exp_lb, ext_pf_tgt = kw["extname"]
        elif kw["likerec"]:
            ext_pf_tgt = kw["likerec"]
        elif ds_obj.get("is_ext_ds") and ds_obj.get("name") and not ds_obj.get("is_unnamed"):
            ext_pf_tgt = ds_obj["name"]

        if ext_pf_tgt:
            cols = self.ds_store.lookup_pf_fields(ext_pf_tgt, self.scope_libs, job_libl=self.job_libl, explicit_lib=ext_exp_lb)
            if cols:
                existing_names = {f["name"] for f in ds_obj["fields"]}
                pf_objs = []
                for c in cols:
                    eff_name = _ds_apply_prefix(c["name"], prefix_spec)
                    if eff_name not in existing_names:
                        pf_objs.append({
                            "name": eff_name, "dtype": c["data_type"], "length": c["length"],
                            "dec": c["scale"], "from_pos": 0, "to_pos": 0,
                            "is_from_to": False, "explicit_byte_len": 0, "len_adj": 0,
                            "raw_kw": "", "desc": c["desc"],
                        })
                ds_obj["fields"] = pf_objs + ds_obj["fields"]

        lds_obj = self._lookup_ds_def(kw["likeds"]) if kw["likeds"] else None
        if lds_obj is not None:
            ref_ds = self._resolve_ds(lds_obj, visited_ds)
            if not ds_obj["fields"]:
                cloned = []
                for sf in ref_ds["fields"]:
                    cp = dict(sf)
                    if prefix_spec:
                        cp["name"] = _ds_apply_prefix(cp["name"], prefix_spec)
                    cloned.append(cp)
                ds_obj["fields"] = cloned

        cur_pos = 1
        field_span = {}
        field_by_name = {}
        overlay_next = {}
        overlaid_parents = set()
        max_end = 0

        for f in ds_obj["fields"]:
            if f.get("nested_ds_obj") is not None:
                sub_ds = self._resolve_ds(f["nested_ds_obj"], visited_ds)
                mult = sub_ds["dim"] or sub_ds["occurs"] or 1
                total_sz = sub_ds["total_length"] * mult
                start = cur_pos
                end = start + total_sz - 1 if total_sz > 0 else start
                f["pos_start"], f["pos_end"], f["field_length"] = start, end, total_sz
                f["dim"] = mult if mult > 1 else 0
                field_span[f["name"]] = (start, end)
                field_by_name[f["name"]] = f
                cur_pos = end + 1 if total_sz > 0 else cur_pos
                max_end = max(max_end, end)
                continue

            self._resolve_field(f)
            f_lds = self._lookup_ds_def(f["likeds"]) if f.get("likeds") else None
            if f_lds is not None:
                unit_sz = self._resolve_ds(f_lds, visited_ds)["total_length"]
            elif f.get("is_from_to") and f.get("explicit_byte_len", 0) > 0:
                unit_sz = f["explicit_byte_len"]
            else:
                unit_sz = calc_ibmi_byte_size(
                    f.get("dtype", "A"), f.get("length", 0),
                    f.get("varying", False), f.get("varying_prefix", 0),
                )

            total_sz = unit_sz * (f.get("dim", 0) or 1)
            ov_tgt = f.get("overlay_target", "")
            ov_pos = f.get("overlay_pos", "")
            samepos_tgt = f.get("samepos", "")

            if f.get("from_pos", 0) > 0:
                start = f["from_pos"]
                end = f["to_pos"] if f.get("to_pos", 0) >= start else (start + total_sz - 1 if total_sz > 0 else start)
                if f.get("to_pos", 0) >= start and not f.get("dim"):
                    total_sz = (end - start) + 1
                cur_pos = max(cur_pos, end + 1)
            elif samepos_tgt and samepos_tgt in field_span:
                start = field_span[samepos_tgt][0]
                end = start + total_sz - 1 if total_sz > 0 else start
                parent_f = field_by_name.get(samepos_tgt)
                if parent_f and not f.get("desc") and parent_f.get("desc"):
                    f["desc"] = parent_f["desc"]
                cur_pos = max(cur_pos, end + 1)
            elif ov_tgt:
                if ov_tgt == ds_obj["name"]:
                    start = int(ov_pos) if ov_pos.isdigit() else cur_pos
                    end = start + total_sz - 1 if total_sz > 0 else start
                    cur_pos = max(cur_pos, end + 1)
                elif ov_tgt in field_span:
                    overlaid_parents.add(ov_tgt)
                    parent_f = field_by_name.get(ov_tgt)
                    if parent_f and not f.get("desc") and parent_f.get("desc"):
                        f["desc"] = parent_f["desc"]
                    base_start, _ = field_span[ov_tgt]
                    if ov_pos.isdigit():
                        start = base_start + int(ov_pos) - 1
                    elif ov_pos == "*NEXT" or ov_tgt in overlay_next:
                        start = overlay_next.get(ov_tgt, base_start)
                    else:
                        start = base_start
                    end = start + total_sz - 1 if total_sz > 0 else start
                    overlay_next[ov_tgt] = end + 1
                else:
                    start = cur_pos
                    end = start + total_sz - 1 if total_sz > 0 else start
                    cur_pos = end + 1 if total_sz > 0 else cur_pos
            else:
                start = cur_pos
                end = start + total_sz - 1 if total_sz > 0 else start
                cur_pos = end + 1 if total_sz > 0 else cur_pos

            f["pos_start"], f["pos_end"], f["field_length"] = start, end, total_sz
            if f.get("name"):
                field_span[f["name"]] = (start, end)
                field_by_name[f["name"]] = f
            max_end = max(max_end, end)

        for f in ds_obj["fields"]:
            f["is_overlaid_parent"] = (f.get("name") in overlaid_parents)

        ds_obj["total_length"] = max(max_end, ds_obj["explicit_len"])
        ds_obj["resolved"] = True
        return ds_obj

    def get_catalog(self):
        cat = []
        for nm, ds in self.ds_defs.items():
            if ds["fields"] or ds["total_length"] > 0 or ds.get("needs_db"):
                cat.append((nm, ds))
        for nm, ds in self.nested_ds_defs.items():
            if ds["fields"] or ds["total_length"] > 0 or ds.get("needs_db"):
                cat.append((nm, ds))
        return cat

    def get_clean_rows(self, ds_obj, prefix="", base_offset=0, visited=None):
        """Mengembalikan baris spek bersih (mengecualikan base field overlay)."""
        if visited is None:
            visited = set()
        if ds_obj["name"] in visited:
            return []
        visited = visited | {ds_obj["name"]}
        rows = []

        for f in ds_obj["fields"]:
            if f.get("is_overlaid_parent"):
                continue

            fname = f.get("name", "")
            dim_n = f.get("dim", 0)
            part = f"{fname}[]" if dim_n > 1 else fname
            full_name = f"{prefix}.{part}" if prefix else part

            sub_ds = f.get("nested_ds_obj")
            if sub_ds is None and f.get("likeds"):
                sub_ds = self._lookup_ds_def(f["likeds"])

            if sub_ds is not None:
                sub_off = base_offset + (f.get("pos_start", 1) - 1)
                rows.extend(self.get_clean_rows(sub_ds, prefix=full_name, base_offset=sub_off, visited=visited))
                continue

            st = base_offset + f.get("pos_start", 1)
            en = base_offset + f.get("pos_end", st)
            flen = f.get("field_length", 0)
            start_val = st if flen > 0 else "-"
            end_val = en if flen > 0 else "-"
            t_lbl = format_ds_type_label(
                f.get("dtype", "A"), f.get("length", 0), f.get("dec", 0), f.get("varying", False), dim_n
            )

            rows.append({
                "field": full_name,
                "type": t_lbl,
                "length": flen,
                "start": start_val,
                "end": end_val,
                "desc": f.get("desc", ""),
            })
        return rows

    def get_json_structure(self, ds_obj, visited=None):
        if visited is None:
            visited = set()
        if ds_obj["name"] in visited:
            return {}
        visited = visited | {ds_obj["name"]}
        obj = {}

        for f in ds_obj["fields"]:
            if f.get("is_overlaid_parent"):
                continue

            fname = f.get("name", "")
            dim_n = f.get("dim", 0)

            sub_ds = f.get("nested_ds_obj")
            if sub_ds is None and f.get("likeds"):
                sub_ds = self._lookup_ds_def(f["likeds"])

            if sub_ds is not None:
                child = self.get_json_structure(sub_ds, visited=visited)
                is_arr = (dim_n > 1) or (sub_ds.get("dim", 0) > 1) or (sub_ds.get("occurs", 0) > 1)
                obj[fname] = [child] if is_arr else child
                continue

            dt = clean_val(f.get("dtype", "A"))
            ln = f.get("length", 0)
            dec = f.get("dec", 0)

            if dt in ("P", "S", "I", "U", "B", "F", "DECFLOAT", "DOUBLE", "REAL"):
                val = 0.0 if (dec > 0 or dt in ("F", "DECFLOAT", "DOUBLE", "REAL")) else 0
            elif dt == "N":
                val = False
            elif dt == "D":
                val = "YYYY-MM-DD"
            elif dt == "T":
                val = "HH:MM:SS"
            elif dt == "Z":
                val = "YYYY-MM-DD-HH.MM.SS.000000"
            else:
                val = f"string({ln})" if ln else ""

            obj[fname] = [val] if dim_n > 1 else val

        return obj


def analyze_payload_integrity(rows, total_length):
    """Mendeteksi celah posisi (GAP) atau tumpang tindih posisi (OVERLAP) pada payload fixed-length."""
    warnings = []
    positioned = []
    for idx, r in enumerate(rows):
        if isinstance(r["start"], int) and isinstance(r["end"], int) and r["length"] > 0:
            positioned.append((idx, r["field"], r["start"], r["end"]))
    if not positioned:
        return warnings

    positioned.sort(key=lambda x: (x[2], x[3], x[0]))

    _, first_fld, first_st, _ = positioned[0]
    if first_st > 1:
        warnings.append(f"GAP awal: posisi 1 - {first_st - 1} ({first_st - 1} byte) tidak terpetakan sebelum '{first_fld}'.")

    max_end = positioned[0][3]
    prev_fld = positioned[0][1]

    for _, fld, st, en in positioned[1:]:
        if st > max_end + 1:
            gap_sz = st - max_end - 1
            warnings.append(
                f"GAP: posisi {max_end + 1} - {st - 1} ({gap_sz} byte) kosong antara '{prev_fld}' dan '{fld}'."
            )
        elif st <= max_end:
            ov_end = min(en, max_end)
            warnings.append(
                f"OVERLAP: '{fld}' ({st}-{en}) menimpa posisi {st}-{ov_end} yang sudah dipakai '{prev_fld}'."
            )
        if en >= max_end:
            max_end = en
            prev_fld = fld

    if total_length > max_end:
        tail_sz = total_length - max_end
        warnings.append(
            f"GAP akhir: posisi {max_end + 1} - {total_length} ({tail_sz} byte) di akhir DS tidak memiliki field."
        )
    return warnings


def build_ds_spec_txt(selected_items):
    """Membangun tabel spek DS bersih (TXT) + catatan integritas GAP/OVERLAP."""
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    header_block = "\n".join([
        "=" * 94,
        f" {DS_APP_TITLE}",
        f" {APP_COPYRIGHT}",
        f" Generated : {ts}",
        "=" * 94,
    ])
    txt_blocks = [header_block]
    export_rows = []

    for it in selected_items:
        prog_label = it["prog_label"]
        ds_key = it["ds_key"]
        ds_obj = it["ds_obj"]
        parser = it["parser"]
        rows = parser.get_clean_rows(ds_obj)
        warnings = analyze_payload_integrity(rows, ds_obj["total_length"])

        w_no = max(2, len(str(len(rows))))
        w_fld = max(10, max((len(r["field"]) for r in rows), default=10))
        w_typ = max(8, max((len(r["type"]) for r in rows), default=8))
        w_len = max(6, max((len(str(r["length"])) for r in rows), default=6))
        w_st = max(5, max((len(str(r["start"])) for r in rows), default=5))
        w_en = max(5, max((len(str(r["end"])) for r in rows), default=5))
        w_dsc = max(11, max((len(r["desc"]) for r in rows), default=11))

        sep = (
            f"-{'-' * w_no}-+-{'-' * w_fld}-+-{'-' * w_typ}-+-"
            f"{'-' * w_len}-+-{'-' * w_st}-+-{'-' * w_en}-+-{'-' * w_dsc}-"
        )
        border = "=" * len(sep)

        mult_info = ""
        if ds_obj.get("occurs", 0) > 1:
            mult_info = f"   |   Occurs : {ds_obj['occurs']}"
        elif ds_obj.get("dim", 0) > 1:
            mult_info = f"   |   Dim : {ds_obj['dim']}"

        lines = [
            "",
            border,
            f" DS : {ds_key}   |   Program : {prog_label}   |   Fields : {len(rows)}   |   Total Length : {ds_obj['total_length']}{mult_info}",
            border,
            (
                f" {'No':<{w_no}} | {'Field Name':<{w_fld}} | {'Type':<{w_typ}} | "
                f"{'Length':<{w_len}} | {'Start':<{w_st}} | {'End':<{w_en}} | {'Description':<{w_dsc}}"
            ),
            sep,
        ]
        if rows:
            for idx, r in enumerate(rows, 1):
                lines.append(
                    f" {idx:<{w_no}} | {r['field']:<{w_fld}} | {r['type']:<{w_typ}} | "
                    f"{r['length']:<{w_len}} | {str(r['start']):<{w_st}} | {str(r['end']):<{w_en}} | {r['desc']}"
                )
                export_rows.append([
                    ds_key, idx, r["field"], r["type"],
                    r["length"], r["start"], r["end"], r["desc"]
                ])
        else:
            lines.append(" (Tidak ada field pada DS ini)")

        lines.append(border)
        if warnings:
            lines.append(" [!] CATATAN INTEGRITAS POSISI (GAP / OVERLAP):")
            for w in warnings:
                lines.append(f"     - {w}")
        else:
            lines.append(" [✔] Integritas Posisi: Rapi (tidak ada GAP maupun OVERLAP).")

        txt_blocks.append("\n".join(lines))

    return "\n\n".join(txt_blocks) + "\n", export_rows


def build_ds_json_txt(selected_items):
    """Membentuk output JSON bersih (TXT) mengikuti hierarki & tipe data DS terpilih."""
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    header_lines = [
        "=" * 78,
        f" {DS_APP_TITLE} - JSON PAYLOAD FORMAT",
        f" {APP_COPYRIGHT}",
        f" Generated : {ts}",
        "=" * 78,
        "",
    ]
    blocks = ["\n".join(header_lines)]
    for it in selected_items:
        ds_key = it["ds_key"]
        ds_obj = it["ds_obj"]
        parser = it["parser"]
        jdata = parser.get_json_structure(ds_obj)
        if ds_obj.get("dim", 0) > 1 or ds_obj.get("occurs", 0) > 1:
            jdata = [jdata]
        jstr = json.dumps(jdata, indent=2, ensure_ascii=False)
        blocks.append(
            "-" * 78 + "\n"
            + f" DS : {ds_key}   |   Program : {it['prog_label']}\n"
            + "-" * 78 + "\n\n"
            + jstr
        )
    return "\n\n\n".join(blocks) + "\n"


def _safe_csv_cell(v):
    if isinstance(v, (int, float)):
        return v
    s = str(v if v is not None else "")
    if s and s[0] in ("=", "+", "@", "\t", "\r"):
        return "'" + s
    if len(s) > 1 and s[0] == "-" and not s[1:].lstrip().isdigit():
        return "'" + s
    return s


def build_ds_spec_csv(selected_items):
    _, export_rows = build_ds_spec_txt(selected_items)
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    headers = ["DS Name", "No", "Field Name", "Type", "Length", "Start", "End", "Description"]
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow([f"# {DS_APP_TITLE} | {APP_COPYRIGHT}"])
    w.writerow([f"# Generated : {ts}"])
    w.writerow([])
    w.writerow(headers)
    w.writerows([[_safe_csv_cell(c) for c in row] for row in export_rows])
    return buf.getvalue()


def build_ds_spec_xlsx_bytes(selected_items):
    """
    Membangun file Microsoft Excel (.xlsx) simpel 1 sheet 'DS Spec' 100% pure stdlib
    (tanpa openpyxl) sehingga ringan saat dikompilasi ke .exe.
    """
    _, export_rows = build_ds_spec_txt(selected_items)
    headers = ["DS Name", "No", "Field Name", "Type", "Length", "Start", "End", "Description"]
    rows_out = export_rows if export_rows else [["(Tidak ada field)", "", "", "", 0, "-", "-", ""]]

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
        '<fill><patternFill patternType="solid"><fgColor rgb="FF1F4E78"/><bgColor indexed="64"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFF4F7FA"/><bgColor indexed="64"/></patternFill></fill>'
        '</fills>'
        '<borders count="2">'
        '<border><left/><right/><top/><bottom/><diagonal/></border>'
        '<border>'
        '<left style="thin"><color rgb="FFD0D7DE"/></left>'
        '<right style="thin"><color rgb="FFD0D7DE"/></right>'
        '<top style="thin"><color rgb="FFD0D7DE"/></top>'
        '<bottom style="thin"><color rgb="FFD0D7DE"/></bottom>'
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

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '</Types>'
    ).encode("utf-8")

    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="DS Spec" sheetId="1" r:id="rId1"/></sheets></workbook>'
    ).encode("utf-8")

    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '</Relationships>'
    ).encode("utf-8")

    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        '</Relationships>'
    ).encode("utf-8")

    sheet_xml = _build_xlsx_sheet_xml(headers, rows_out)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/styles.xml", styles_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return buf.getvalue()


