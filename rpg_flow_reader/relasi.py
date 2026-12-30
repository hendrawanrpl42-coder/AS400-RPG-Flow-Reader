"""Object Relationship Engine: SQLite WAL Cache, Delta/Full Sync, *VARIABLE Tracer, PF->LF & Impact Tree."""

import csv
import datetime
import io
import json
import os
import re
import sqlite3
import sys
import threading
import time
import zipfile
from collections import OrderedDict, defaultdict, deque
from xml.sax.saxutils import escape as xml_escape

from .config import (
    APP_COPYRIGHT,
    APP_TITLE,
    HAS_PYODBC,
    IBMI_B_L,
    IBMI_B_R,
    IBMI_IDENT,
    pyodbc,
    IBM_PGM_RUNTIME_PREFIXES,
    IBM_SRVPGM_RUNTIME_PREFIXES,
    RPG_KEYWORDS_NON_VAR,
    _log_server,
    get_app_base_dir,
)
from .ds_parser import SYSTEM_SCHEMAS_EXCLUDE
from .exporters import _build_xlsx_sheet_xml, _sanitize_xlsx_text
from .ibmi_odbc import (
    AS400ConnectionLost,
    _check_conn_error,
    _close_cursor_silent,
    download_source_3layer_ram,
    drop_qtemp_object_silent,
    fetch_pgmref_ram,
    fetch_source_to_ram,
    is_connection_alive,
    quick_lookup_object_statistics,
    safe_qcmdexc,
)
from .analyzer.helpers import (
    _cl_extract_param,
    _cl_extract_vars,
    _cl_split_lib_obj,
    _detect_implicit_col1_full_free,
    _detect_is_cl_source,
    _detect_is_rpg3_source,
    _is_ctdata_marker,
    _is_free_directive_col1,
    _parse_fixed_c_line_full,
    _is_fixed_comment,
    _split_inline_comment,
    _strip_block_comments_inline,
)
from .utils import _strip_rpg_string_literals, clean_text, clean_val, is_valid_ibmi_sysname, sanitize_sysname

# ======================================================================
# 2D. RELASI OBJEK ENGINE v8.5 (SHARED SQLITE ACID CACHE, PRE-CHECK & DELTA UPSERT)
# ======================================================================
REL_APP_TITLE = "AS/400 FULL IMPACT ANALYZER (OFFLINE-FIRST, SQLITE ACID & DELTA SYNC)"

CACHE_DIR_NAME = "cache"
REL_SQLITE_FILENAME = "relasi_cache.db"
SENTINEL_SCANNED = "__SCANNED__"
DYNAMIC_LIBS = {"", "*LIBL", "*CURLIB"}
VALID_IBMI_OBJ_RE = re.compile(r"^[A-Z#@$][A-Z0-9#@$_]{0,9}$")
PGM_OBJECT_TYPES = {"*PGM", "*SRVPGM", "*MODULE"}
DELTA_BULK_THRESHOLD = 100  # >100 program berubah -> otomatis bulk *ALL

CSV_HEADERS_REL = [
    "source_lib", "source_pgm", "source_desc",
    "target_lib", "target_obj", "target_desc",
    "object_type", "file_usage"
]
DESC_HEADERS_REL = ["library", "obj_name", "obj_type", "obj_desc"]
DBR_HEADERS_REL = ["pf_lib", "pf_name", "lf_lib", "lf_name"]
VAR_HEADERS_REL = [
    "source_lib", "source_pgm", "src_location",
    "detection_method", "var_name", "resolved_obj",
    "resolution_type", "evidence_line"
]

_DB_LOCK = threading.RLock()
_REL_INDEX_LOCK = threading.RLock()
DESC_CACHE = {}                    # {(LIB, OBJ): DESC}
DESC_CACHE_TYPED = {}              # {(LIB, OBJ, OBJTYPE): DESC}
DESC_SCANNED_LIBS = set()

DBR_CACHE = defaultdict(list)      # {(PF_LIB, PF_NAME): [(LF_LIB, LF_NAME), ...]}
DBR_SCANNED_LIBS = set()
LF_KEYS_CACHE = {}                 # {(LIB, FILE): {"unique": bool, "keys": [...]}}

VAR_CACHE = defaultdict(list)      # {(SRC_LIB, SRC_PGM): [var_trace_dicts]}
VAR_TRACED_PGMS = set()            # {(SRC_LIB, SRC_PGM)}
VAR_TOTAL_BY_LIB = {}              # {LIB: count}
VAR_DONE_BY_LIB = {}               # {LIB: count}

OBJ_HOME_LIBS = defaultdict(list)  # {OBJ: [LIB1, LIB2, ...]}
REL_SCANNED_LIBS = set()
LIB_META_CACHE = {}                # {LIB: {has_desc, has_dbr, has_rel, pgm_count, file_count, stamp_count, last_sync_at, ...}}
callee_index = defaultdict(list)   # {(source_lib, source_pgm): [rows]}
caller_index = defaultdict(list)   # {target_obj: [rows]}
total_rel_count = 0

_ACTIVE_REL_HOST = ""
_INIT_DB_PATHS = set()

_SYNC_LOCK = threading.Lock()
_SYNC_STATE_LOCK = threading.Lock()
SERVER_SYNC_STATE = {
    "running": False,
    "user": "",
    "ip": "",
    "mode": "",
    "stage": "",
    "percent": 0,
    "logs": deque(maxlen=250),
    "error": "",
}
REL_CACHE_DIR_OVERRIDE = ""


def _set_active_rel_host(host=""):
    global _ACTIVE_REL_HOST
    h = re.sub(r"[^A-Za-z0-9._-]", "_", str(host or "").strip()).upper()
    _ACTIVE_REL_HOST = h


def _get_rel_cache_dir():
    d = REL_CACHE_DIR_OVERRIDE or os.path.join(get_app_base_dir(), CACHE_DIR_NAME)
    os.makedirs(d, exist_ok=True)
    return d


def _get_rel_db_path(host=""):
    eff_host = re.sub(r"[^A-Za-z0-9._-]", "_", str(host or "").strip()).upper() or _ACTIVE_REL_HOST
    if eff_host and not REL_CACHE_DIR_OVERRIDE:
        fname = f"relasi_cache_{eff_host}.db"
    else:
        fname = REL_SQLITE_FILENAME
    return os.path.join(_get_rel_cache_dir(), fname)


def _get_cache_csv_path(filename):
    return os.path.join(_get_rel_cache_dir(), filename)


def _open_rel_db(host=""):
    """Membuka koneksi SQLite WAL (ACID) ke cache/relasi_cache.db."""
    db_path = _get_rel_db_path(host=host)
    abs_p = os.path.abspath(db_path)
    need_wal = (abs_p not in _INIT_DB_PATHS) or (not os.path.exists(abs_p)) or (os.path.getsize(abs_p) == 0)
    conn = sqlite3.connect(db_path, timeout=30.0)
    if need_wal:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA temp_store=MEMORY")
    return conn


def _is_csv_empty_or_header_only(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return True
    try:
        with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
            non_empty = 0
            for ln in f:
                if ln.strip():
                    non_empty += 1
                    if non_empty >= 2:
                        return False
        return True
    except Exception:
        return True


def _open_csv_dictreader_rel(path, expected_headers, header_check_col):
    rows = []
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return rows
    try:
        with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
            first_line = f.readline()
            delimiter = ";" if first_line.count(";") > first_line.count(",") else ","
            has_header = header_check_col.lower() in first_line.lower()
            f.seek(0)
            if has_header:
                reader = csv.DictReader(f, delimiter=delimiter)
                if reader.fieldnames:
                    reader.fieldnames = [h.strip() for h in reader.fieldnames]
            else:
                reader = csv.DictReader(f, fieldnames=expected_headers, delimiter=delimiter)
            for row in reader:
                if not row:
                    continue
                for col in expected_headers:
                    if col not in row or row[col] is None:
                        row[col] = ""
                rows.append(row)
    except Exception:
        pass
    return rows


def _ensure_rel_db_schema(db):
    db_row = db.execute("PRAGMA database_list").fetchone()
    db_file = os.path.abspath(db_row[2]) if (db_row and len(db_row) >= 3 and db_row[2]) else ""
    if db_file and db_file in _INIT_DB_PATHS and os.path.exists(db_file) and os.path.getsize(db_file) > 0:
        return

    db.executescript("""
        CREATE TABLE IF NOT EXISTS lib_meta (
            library TEXT PRIMARY KEY,
            has_desc INTEGER DEFAULT 0,
            has_dbr INTEGER DEFAULT 0,
            has_rel INTEGER DEFAULT 0,
            pgm_count INTEGER DEFAULT 0,
            pgm_max_created TEXT DEFAULT '',
            pgm_max_changed TEXT DEFAULT '',
            pgm_max_restored TEXT DEFAULT '',
            pgm_sum_size INTEGER DEFAULT 0,
            file_count INTEGER DEFAULT 0,
            file_max_created TEXT DEFAULT '',
            last_sync_at TEXT DEFAULT '',
            last_sync_mode TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS obj_stamps (
            library TEXT NOT NULL,
            obj_name TEXT NOT NULL,
            obj_type TEXT NOT NULL,
            obj_attr TEXT DEFAULT '',
            obj_size INTEGER DEFAULT 0,
            obj_created TEXT DEFAULT '',
            obj_changed TEXT DEFAULT '',
            obj_restored TEXT DEFAULT '',
            obj_text TEXT DEFAULT '',
            PRIMARY KEY (library, obj_name, obj_type)
        );

        CREATE TABLE IF NOT EXISTS obj_desc (
            library TEXT NOT NULL,
            obj_name TEXT NOT NULL,
            obj_type TEXT NOT NULL,
            obj_desc TEXT DEFAULT '',
            PRIMARY KEY (library, obj_name, obj_type)
        );

        CREATE TABLE IF NOT EXISTS dbr_rel (
            pf_lib TEXT NOT NULL,
            pf_name TEXT NOT NULL,
            lf_lib TEXT NOT NULL,
            lf_name TEXT NOT NULL,
            PRIMARY KEY (pf_lib, pf_name, lf_lib, lf_name)
        );
        CREATE INDEX IF NOT EXISTS idx_dbr_lflib ON dbr_rel(lf_lib);

        CREATE TABLE IF NOT EXISTS impact_rel (
            source_lib TEXT NOT NULL,
            source_pgm TEXT NOT NULL,
            source_desc TEXT DEFAULT '',
            target_lib TEXT NOT NULL,
            target_obj TEXT NOT NULL,
            target_desc TEXT DEFAULT '',
            object_type TEXT NOT NULL,
            file_usage TEXT NOT NULL,
            PRIMARY KEY (source_lib, source_pgm, target_lib, target_obj, object_type, file_usage)
        );
        CREATE INDEX IF NOT EXISTS idx_rel_tgt ON impact_rel(target_obj);

        CREATE TABLE IF NOT EXISTS var_trace (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_lib TEXT NOT NULL,
            source_pgm TEXT NOT NULL,
            src_location TEXT DEFAULT '',
            detection_method TEXT DEFAULT '',
            var_name TEXT DEFAULT '',
            resolved_obj TEXT DEFAULT '',
            resolution_type TEXT DEFAULT '',
            evidence_line TEXT DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_var_src ON var_trace(source_lib, source_pgm);
    """)
    if db_file and os.path.exists(db_file) and os.path.getsize(db_file) > 0:
        _INIT_DB_PATHS.add(db_file)


def _migrate_legacy_csvs_into_sqlite(db):
    """
    Migrasi satu kali (one-time) bila relasi_cache.db masih kosong namun ada 4 CSV lama
    di folder cache/ maupun di folder root sebelah .py/.exe.
    """
    cur = db.execute("SELECT COUNT(*) FROM lib_meta")
    if (cur.fetchone() or [0])[0] > 0:
        return 0

    base_dir = get_app_base_dir()
    cache_dir = _get_rel_cache_dir()

    def _pick_csv(fname):
        c_in = os.path.join(cache_dir, fname)
        if not _is_csv_empty_or_header_only(c_in):
            return c_in
        if not REL_CACHE_DIR_OVERRIDE:
            c_root = os.path.join(base_dir, fname)
            if os.path.abspath(c_root) != os.path.abspath(c_in) and not _is_csv_empty_or_header_only(c_root):
                return c_root
        return ""

    p_desc = _pick_csv("as400_desc_cache.csv")
    p_dbr = _pick_csv("as400_dbr_cache.csv")
    p_rel = _pick_csv("as400_impact_cache.csv")
    p_var = _pick_csv("as400_var_cache.csv")
    if not (p_desc or p_dbr or p_rel or p_var):
        return 0

    desc_libs, dbr_libs, rel_libs = set(), set(), set()
    desc_rows_in, dbr_rows_in, rel_rows_in, var_rows_in = [], [], [], []

    if p_desc:
        for r in _open_csv_dictreader_rel(p_desc, DESC_HEADERS_REL, "obj_name"):
            lb, nm, tp = clean_val(r.get("library")), clean_val(r.get("obj_name")), clean_val(r.get("obj_type"))
            ds = clean_text(r.get("obj_desc")).strip()
            if not lb:
                continue
            desc_libs.add(lb)
            if nm and nm != SENTINEL_SCANNED:
                desc_rows_in.append((lb, nm, tp, ds))

    if p_dbr:
        for r in _open_csv_dictreader_rel(p_dbr, DBR_HEADERS_REL, "pf_name"):
            pl, pn = clean_val(r.get("pf_lib")), clean_val(r.get("pf_name"))
            ll, ln = clean_val(r.get("lf_lib")), clean_val(r.get("lf_name"))
            if not pl:
                continue
            dbr_libs.add(pl)
            if pn and pn != SENTINEL_SCANNED and ln and ln != pn:
                dbr_rows_in.append((pl, pn, ll or pl, ln))

    if p_rel:
        for r in _open_csv_dictreader_rel(p_rel, CSV_HEADERS_REL, "source_pgm"):
            sl, sp = clean_val(r.get("source_lib")), clean_val(r.get("source_pgm"))
            if not sl:
                continue
            rel_libs.add(sl)
            if not sp or sp == SENTINEL_SCANNED:
                continue
            rel_rows_in.append((
                sl, sp, clean_text(r.get("source_desc")).strip(),
                clean_val(r.get("target_lib")) or "*LIBL",
                clean_val(r.get("target_obj")),
                clean_text(r.get("target_desc")).strip(),
                clean_val(r.get("object_type")),
                clean_text(r.get("file_usage")).strip(),
            ))

    if p_var:
        for r in _open_csv_dictreader_rel(p_var, VAR_HEADERS_REL, "source_pgm"):
            sl, sp = clean_val(r.get("source_lib")), clean_val(r.get("source_pgm"))
            if sl and sp:
                var_rows_in.append((
                    sl, sp, clean_text(r.get("src_location")).strip(),
                    clean_text(r.get("detection_method")).strip(),
                    clean_val(r.get("var_name")),
                    clean_val(r.get("resolved_obj")),
                    clean_val(r.get("resolution_type")),
                    clean_text(r.get("evidence_line")).strip(),
                ))

    all_libs = sorted(desc_libs | dbr_libs | rel_libs)
    if not all_libs and not var_rows_in:
        return 0

    now_s = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db:
        if desc_rows_in:
            db.executemany("INSERT OR REPLACE INTO obj_desc (library, obj_name, obj_type, obj_desc) VALUES (?, ?, ?, ?)", desc_rows_in)
        if dbr_rows_in:
            db.executemany("INSERT OR IGNORE INTO dbr_rel (pf_lib, pf_name, lf_lib, lf_name) VALUES (?, ?, ?, ?)", dbr_rows_in)
        if rel_rows_in:
            db.executemany(
                "INSERT OR REPLACE INTO impact_rel (source_lib, source_pgm, source_desc, target_lib, target_obj, target_desc, object_type, file_usage) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                rel_rows_in,
            )
        if var_rows_in:
            db.executemany(
                "INSERT INTO var_trace (source_lib, source_pgm, src_location, detection_method, var_name, resolved_obj, resolution_type, evidence_line) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                var_rows_in,
            )
        for lb in all_libs:
            db.execute(
                "INSERT OR REPLACE INTO lib_meta (library, has_desc, has_dbr, has_rel, last_sync_at, last_sync_mode) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (lb, 1 if lb in desc_libs else 0, 1 if lb in dbr_libs else 0, 1 if lb in rel_libs else 0, now_s, "CSV_MIGRATED"),
            )

    _log_server(
        f"[CACHE]  Auto-migrasi CSV lama -> SQLite ({REL_SQLITE_FILENAME}): "
        f"{len(all_libs)} lib · {len(rel_rows_in)} relasi · {len(desc_rows_in)} desc · {len(dbr_rows_in)} PF->LF"
    )
    return len(rel_rows_in) + len(desc_rows_in) + len(dbr_rows_in)


def init_rel_sqlite_db():
    """Inisialisasi SQLite Shared Cache (cache/relasi_cache.db) + auto-migrasi CSV lama bila ada."""
    with _DB_LOCK:
        db = _open_rel_db()
        try:
            _ensure_rel_db_schema(db)
            _migrate_legacy_csvs_into_sqlite(db)
        finally:
            db.close()


# Alias kompatibilitas ke nama lama
init_rel_csv_caches = init_rel_sqlite_db


def _register_home_lib_rel(obj_name, lib_name):
    if obj_name and lib_name and lib_name not in DYNAMIC_LIBS and not lib_name.startswith("*"):
        if lib_name not in OBJ_HOME_LIBS[obj_name]:
            OBJ_HOME_LIBS[obj_name].append(lib_name)


def rebuild_all_memory_indexes():
    """Muat ulang seluruh indeks relasi O(1) ke RAM dari SQLite Shared Cache secara atomic snapshot."""
    global total_rel_count
    with _DB_LOCK:
        db = _open_rel_db()
        try:
            _ensure_rel_db_schema(db)
            meta_rows = db.execute(
                "SELECT library, has_desc, has_dbr, has_rel, pgm_count, pgm_max_created, pgm_max_changed, "
                "pgm_max_restored, pgm_sum_size, file_count, file_max_created, last_sync_at, last_sync_mode "
                "FROM lib_meta"
            ).fetchall()
            stamp_cnt_rows = db.execute("SELECT library, COUNT(*) FROM obj_stamps GROUP BY library").fetchall()
            desc_rows = db.execute("SELECT library, obj_name, obj_type, obj_desc FROM obj_desc").fetchall()
            dbr_rows = db.execute("SELECT pf_lib, pf_name, lf_lib, lf_name FROM dbr_rel").fetchall()
            rel_rows = db.execute(
                "SELECT source_lib, source_pgm, source_desc, target_lib, target_obj, target_desc, object_type, file_usage "
                "FROM impact_rel"
            ).fetchall()
            var_rows = db.execute(
                "SELECT source_lib, source_pgm, src_location, detection_method, var_name, resolved_obj, resolution_type, evidence_line "
                "FROM var_trace"
            ).fetchall()
        finally:
            db.close()

    stamp_cnt_map = {sys.intern(clean_val(r[0])): int(r[1] or 0) for r in stamp_cnt_rows if clean_val(r[0])}

    new_desc = {}
    new_desc_typed = {}
    new_desc_libs = set()
    new_dbr = defaultdict(list)
    new_dbr_sets = defaultdict(set)
    new_dbr_libs = set()
    new_var = defaultdict(list)
    new_var_traced = set()
    new_home_libs = defaultdict(list)
    new_home_sets = defaultdict(set)
    new_rel_libs = set()
    new_meta = {}
    new_callee = defaultdict(list)
    new_caller = defaultdict(list)
    new_tot_rel = 0
    var_pgms_by_lib = defaultdict(set)

    def _reg_home(obj_nm, lb_nm):
        if obj_nm and lb_nm and lb_nm not in DYNAMIC_LIBS and not lb_nm.startswith("*"):
            hs = new_home_sets[obj_nm]
            if lb_nm not in hs:
                hs.add(lb_nm)
                new_home_libs[obj_nm].append(lb_nm)

    for m in meta_rows:
        lb = clean_val(m[0])
        if not lb:
            continue
        lb = sys.intern(lb)
        if m[1]:
            new_desc_libs.add(lb)
        if m[2]:
            new_dbr_libs.add(lb)
        if m[3]:
            new_rel_libs.add(lb)
        new_meta[lb] = {
            "library": lb,
            "has_desc": bool(m[1]),
            "has_dbr": bool(m[2]),
            "has_rel": bool(m[3]),
            "pgm_count": int(m[4] or 0),
            "pgm_max_created": m[5] or "",
            "pgm_max_changed": m[6] or "",
            "pgm_max_restored": m[7] or "",
            "pgm_sum_size": int(m[8] or 0),
            "file_count": int(m[9] or 0),
            "file_max_created": m[10] or "",
            "last_sync_at": m[11] or "",
            "last_sync_mode": m[12] or "",
            "stamp_count": stamp_cnt_map.get(lb, 0),
        }

    for lb, nm, tp, ds in desc_rows:
        lb, nm, tp = clean_val(lb), clean_val(nm), clean_val(tp)
        ds = clean_text(ds).strip()
        if not lb:
            continue
        lb = sys.intern(lb)
        new_desc_libs.add(lb)
        if nm and nm != SENTINEL_SCANNED:
            nm = sys.intern(nm)
            _reg_home(nm, lb)
            if ds:
                if tp:
                    new_desc_typed[(lb, nm, sys.intern(tp))] = ds
                if (lb, nm) not in new_desc:
                    new_desc[(lb, nm)] = ds

    for pf_lib, pf_name, lf_lib, lf_name in dbr_rows:
        pf_lib, pf_name = clean_val(pf_lib), clean_val(pf_name)
        lf_lib, lf_name = clean_val(lf_lib), clean_val(lf_name)
        if not pf_lib:
            continue
        pf_lib = sys.intern(pf_lib)
        new_dbr_libs.add(pf_lib)
        if pf_name and pf_name != SENTINEL_SCANNED and lf_name and lf_name != pf_name:
            pf_name = sys.intern(pf_name)
            lf_name = sys.intern(lf_name)
            actual_lf_lib = sys.intern(lf_lib or pf_lib)
            _reg_home(pf_name, pf_lib)
            _reg_home(lf_name, actual_lf_lib)
            pair = (actual_lf_lib, lf_name)
            ds_set = new_dbr_sets[(pf_lib, pf_name)]
            if pair not in ds_set:
                ds_set.add(pair)
                new_dbr[(pf_lib, pf_name)].append(pair)

    for sl, sp, sdesc, tl, tobj, tdesc, otyp, fusg in rel_rows:
        s_lib, s_pgm = clean_val(sl), clean_val(sp)
        t_obj = clean_val(tobj)
        if not s_lib:
            continue
        s_lib = sys.intern(s_lib)
        new_rel_libs.add(s_lib)
        if not s_pgm or s_pgm == SENTINEL_SCANNED:
            continue
        s_pgm = sys.intern(s_pgm)
        t_lib = sys.intern(clean_val(tl) or "*LIBL")
        o_typ = sys.intern(clean_val(otyp)) if clean_val(otyp) else ""
        if t_obj:
            t_obj = sys.intern(t_obj)
            if t_obj == "*VARIABLE":
                var_pgms_by_lib[s_lib].add((s_lib, s_pgm))
        r_dict = {
            "source_lib": s_lib,
            "source_pgm": s_pgm,
            "source_desc": clean_text(sdesc).strip(),
            "target_lib": t_lib,
            "target_obj": t_obj,
            "target_desc": clean_text(tdesc).strip(),
            "object_type": o_typ,
            "file_usage": clean_text(fusg).strip(),
        }
        new_tot_rel += 1
        _reg_home(s_pgm, s_lib)
        new_callee[(s_lib, s_pgm)].append(r_dict)
        if t_obj:
            new_caller[t_obj].append(r_dict)

    for sl, sp, sloc, dm, vnm, robj, rtyp, evl in var_rows:
        s_lib, s_pgm = clean_val(sl), clean_val(sp)
        if not s_lib or not s_pgm:
            continue
        s_lib, s_pgm = sys.intern(s_lib), sys.intern(s_pgm)
        new_var_traced.add((s_lib, s_pgm))
        r_obj = clean_val(robj)
        if r_obj:
            r_obj = sys.intern(r_obj)
        entry = {
            "source_lib": s_lib,
            "source_pgm": s_pgm,
            "src_location": clean_text(sloc).strip(),
            "detection_method": clean_text(dm).strip(),
            "var_name": clean_val(vnm),
            "resolved_obj": r_obj,
            "resolution_type": clean_val(rtyp),
            "evidence_line": clean_text(evl).strip(),
        }
        new_var[(s_lib, s_pgm)].append(entry)
        if entry["resolution_type"] == "RESOLVED_LITERAL" and r_obj:
            new_caller[r_obj].append({
                "source_lib": s_lib,
                "source_pgm": s_pgm,
                "source_desc": "",
                "target_lib": "*LIBL",
                "target_obj": r_obj,
                "target_desc": "",
                "object_type": "*PGM",
                "file_usage": f"Dynamic via [{entry['var_name']}]",
                "_is_dynamic_var": True,
                "_var_name": entry["var_name"],
                "_src_location": entry["src_location"],
            })

    new_var_total_by_lib = {lb: len(pgms) for lb, pgms in var_pgms_by_lib.items()}
    new_var_done_by_lib = {
        lb: sum(1 for k in pgms if k in new_var_traced)
        for lb, pgms in var_pgms_by_lib.items()
    }

    with _REL_INDEX_LOCK:
        DESC_CACHE.clear()
        DESC_CACHE.update(new_desc)
        DESC_CACHE_TYPED.clear()
        DESC_CACHE_TYPED.update(new_desc_typed)
        DESC_SCANNED_LIBS.clear()
        DESC_SCANNED_LIBS.update(new_desc_libs)

        DBR_CACHE.clear()
        DBR_CACHE.update(new_dbr)
        DBR_SCANNED_LIBS.clear()
        DBR_SCANNED_LIBS.update(new_dbr_libs)

        VAR_CACHE.clear()
        VAR_CACHE.update(new_var)
        VAR_TRACED_PGMS.clear()
        VAR_TRACED_PGMS.update(new_var_traced)
        VAR_TOTAL_BY_LIB.clear()
        VAR_TOTAL_BY_LIB.update(new_var_total_by_lib)
        VAR_DONE_BY_LIB.clear()
        VAR_DONE_BY_LIB.update(new_var_done_by_lib)

        OBJ_HOME_LIBS.clear()
        OBJ_HOME_LIBS.update(new_home_libs)
        REL_SCANNED_LIBS.clear()
        REL_SCANNED_LIBS.update(new_rel_libs)
        LIB_META_CACHE.clear()
        LIB_META_CACHE.update(new_meta)
        callee_index.clear()
        callee_index.update(new_callee)
        caller_index.clear()
        caller_index.update(new_caller)
        total_rel_count = new_tot_rel
        return total_rel_count


def get_all_cached_libs_sorted():
    with _REL_INDEX_LOCK:
        all_libs = sorted(REL_SCANNED_LIBS | DESC_SCANNED_LIBS | DBR_SCANNED_LIBS | set(LIB_META_CACHE.keys()))
        return [lb for lb in all_libs if lb]


def _build_cached_libs_status_unlocked():
    all_libs = sorted(REL_SCANNED_LIBS | DESC_SCANNED_LIBS | DBR_SCANNED_LIBS | set(LIB_META_CACHE.keys()))
    libs = [lb for lb in all_libs if lb]
    out = []
    for lb in libs:
        if lb in VAR_TOTAL_BY_LIB or not callee_index:
            var_total = VAR_TOTAL_BY_LIB.get(lb, 0)
            var_done = VAR_DONE_BY_LIB.get(lb, 0)
        else:
            var_total = sum(
                1 for (sl, _), rws in callee_index.items()
                if sl == lb and any(clean_val(x.get("target_obj", "")) == "*VARIABLE" for x in rws)
            )
            var_done = sum(
                1 for (sl, sp), rws in callee_index.items()
                if sl == lb and (sl, sp) in VAR_TRACED_PGMS and any(clean_val(x.get("target_obj", "")) == "*VARIABLE" for x in rws)
            )
        lm = LIB_META_CACHE.get(lb) or {}
        out.append({
            "lib": lb,
            "has_rel": lb in REL_SCANNED_LIBS,
            "has_desc": lb in DESC_SCANNED_LIBS,
            "has_dbr": lb in DBR_SCANNED_LIBS,
            "var_done": var_done,
            "var_total": var_total,
            "stamp_count": lm.get("stamp_count", 0),
            "last_sync_at": lm.get("last_sync_at", ""),
            "last_sync_mode": lm.get("last_sync_mode", ""),
        })
    return libs, out


def get_cached_libs_status():
    with _REL_INDEX_LOCK:
        _, out = _build_cached_libs_status_unlocked()
        return out


def get_rel_status_snapshot():
    with _REL_INDEX_LOCK:
        libs, status = _build_cached_libs_status_unlocked()
        return {"libs": libs, "status": status, "total_rel_count": total_rel_count}


def get_scoped_desc_rel(lib_name, obj_name, scope_libs, obj_type="", fallback_desc=""):
    u_lib = clean_val(lib_name)
    u_obj = clean_val(obj_name)
    u_typ = clean_val(obj_type)
    if not u_obj:
        return ""
    with _REL_INDEX_LOCK:
        if u_lib and u_lib not in DYNAMIC_LIBS and not u_lib.startswith("*"):
            if u_typ and (u_lib, u_obj, u_typ) in DESC_CACHE_TYPED:
                return DESC_CACHE_TYPED[(u_lib, u_obj, u_typ)]
            if (u_lib, u_obj) in DESC_CACHE:
                return DESC_CACHE[(u_lib, u_obj)]
        for slb in scope_libs:
            if u_typ and (slb, u_obj, u_typ) in DESC_CACHE_TYPED:
                return DESC_CACHE_TYPED[(slb, u_obj, u_typ)]
            if (slb, u_obj) in DESC_CACHE:
                return DESC_CACHE[(slb, u_obj)]
    return clean_text(fallback_desc).strip()


def clear_var_from_sqlite(lib_list=None, pgm_pairs=None, append_rows=None):
    libs_set = {clean_val(lb) for lb in (lib_list or []) if clean_val(lb)}
    pairs_set = {(clean_val(lb), clean_val(pg)) for lb, pg in (pgm_pairs or [])}
    with _DB_LOCK:
        db = _open_rel_db()
        try:
            _ensure_rel_db_schema(db)
            with db:
                for lb in libs_set:
                    db.execute("DELETE FROM var_trace WHERE source_lib = ?", (lb,))
                for lb, pg in pairs_set:
                    db.execute("DELETE FROM var_trace WHERE source_lib = ? AND source_pgm = ?", (lb, pg))
                if append_rows:
                    db.executemany(
                        "INSERT INTO var_trace (source_lib, source_pgm, src_location, detection_method, var_name, resolved_obj, resolution_type, evidence_line) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        append_rows,
                    )
        finally:
            db.close()


clear_var_from_csv = clear_var_from_sqlite


def translate_file_usage_rel(usage_code):
    mapping = {
        0: "N/A", 1: "Input (Read Only)", 2: "Output (Write Only)",
        3: "Input/Output (I/O)", 4: "Update Only", 5: "Input/Update (UF)",
        6: "Output/Update", 7: "Input/Output/Update (Full)", 8: "N/S"
    }
    code_str = clean_val(usage_code)
    if code_str.isdigit():
        return mapping.get(int(code_str), f"Code {code_str}")
    if code_str in ("INPUT", "OUTPUT", "UPDATE", "I/O", "INPUT/OUTPUT", "INPUT/UPDATE", "FULL"):
        return code_str.title()
    return code_str or "N/A"


def _norm_ts_str(val):
    if val is None:
        return ""
    if isinstance(val, (bytes, bytearray)):
        val = val.decode("utf-8", errors="ignore")
    return str(val).replace("\x00", "").strip().upper()


def _fetch_lib_aggregate_fingerprint(cursor, library, is_real_odbc=False):
    """
    Pre-Check 1-Baris per Library (<0.5 detik):
    - Program (*PGM *SRVPGM *MODULE): COUNT, MAX(OBJCREATED), MAX(CHANGE_TIMESTAMP), MAX(RESTORE_TIMESTAMP), SUM(OBJSIZE).
    - File (*FILE): HANYA COUNT dan MAX(OBJCREATED) agar pertumbuhan data PF harian tidak memicu false positive!
    """
    lib = sanitize_sysname(library)
    fp = {
        "ok": False,
        "error": "",
        "pgm_count": 0,
        "pgm_max_created": "",
        "pgm_max_changed": "",
        "pgm_max_restored": "",
        "pgm_sum_size": 0,
        "file_count": 0,
        "file_max_created": "",
        "has_restore_col": True,
    }
    if not lib:
        return fp

    if is_real_odbc:
        try:
            cursor.execute(
                "SELECT "
                "COALESCE(SUM(CASE WHEN OBJTYPE IN ('*PGM','*SRVPGM','*MODULE') THEN 1 ELSE 0 END), 0), "
                "COALESCE(CHAR(MAX(CASE WHEN OBJTYPE IN ('*PGM','*SRVPGM','*MODULE') THEN OBJCREATED END)), ''), "
                "COALESCE(CHAR(MAX(CASE WHEN OBJTYPE IN ('*PGM','*SRVPGM','*MODULE') THEN CHANGE_TIMESTAMP END)), ''), "
                "COALESCE(CHAR(MAX(CASE WHEN OBJTYPE IN ('*PGM','*SRVPGM','*MODULE') THEN RESTORE_TIMESTAMP END)), ''), "
                "COALESCE(SUM(CASE WHEN OBJTYPE IN ('*PGM','*SRVPGM','*MODULE') THEN BIGINT(OBJSIZE) ELSE 0 END), 0), "
                "COALESCE(SUM(CASE WHEN OBJTYPE = '*FILE' THEN 1 ELSE 0 END), 0), "
                "COALESCE(CHAR(MAX(CASE WHEN OBJTYPE = '*FILE' THEN OBJCREATED END)), '') "
                f"FROM TABLE(QSYS2.OBJECT_STATISTICS('{lib}', '*PGM *SRVPGM *MODULE *FILE')) AS X"
            )
            r = cursor.fetchone()
            if r:
                fp["pgm_count"] = int(r[0] or 0)
                fp["pgm_max_created"] = _norm_ts_str(r[1])
                fp["pgm_max_changed"] = _norm_ts_str(r[2])
                fp["pgm_max_restored"] = _norm_ts_str(r[3])
                fp["pgm_sum_size"] = int(r[4] or 0)
                fp["file_count"] = int(r[5] or 0)
                fp["file_max_created"] = _norm_ts_str(r[6])
                fp["ok"] = True
                return fp
        except Exception as e_comb:
            _check_conn_error(e_comb)

    try:
        cursor.execute(
            "SELECT COUNT(*), COALESCE(CHAR(MAX(OBJCREATED)), ''), "
            "COALESCE(CHAR(MAX(CHANGE_TIMESTAMP)), ''), "
            "COALESCE(CHAR(MAX(RESTORE_TIMESTAMP)), ''), "
            "COALESCE(SUM(BIGINT(OBJSIZE)), 0) "
            f"FROM TABLE(QSYS2.OBJECT_STATISTICS('{lib}', '*PGM *SRVPGM *MODULE')) AS X"
        )
        r = cursor.fetchone()
        if r:
            fp["pgm_count"] = int(r[0] or 0)
            fp["pgm_max_created"] = _norm_ts_str(r[1])
            fp["pgm_max_changed"] = _norm_ts_str(r[2])
            fp["pgm_max_restored"] = _norm_ts_str(r[3])
            fp["pgm_sum_size"] = int(r[4] or 0)
            fp["ok"] = True
    except Exception as e1:
        _check_conn_error(e1)
        fp["has_restore_col"] = False
        try:
            cursor.execute(
                "SELECT COUNT(*), COALESCE(CHAR(MAX(OBJCREATED)), ''), "
                "COALESCE(CHAR(MAX(CHANGE_TIMESTAMP)), ''), "
                "COALESCE(SUM(BIGINT(OBJSIZE)), 0) "
                f"FROM TABLE(QSYS2.OBJECT_STATISTICS('{lib}', '*PGM *SRVPGM *MODULE')) AS X"
            )
            r = cursor.fetchone()
            if r:
                fp["pgm_count"] = int(r[0] or 0)
                fp["pgm_max_created"] = _norm_ts_str(r[1])
                fp["pgm_max_changed"] = _norm_ts_str(r[2])
                fp["pgm_sum_size"] = int(r[3] or 0)
                fp["ok"] = True
        except Exception as e2:
            _check_conn_error(e2)
            fp["error"] = str(e2)
            return fp

    try:
        cursor.execute(
            "SELECT COUNT(*), COALESCE(CHAR(MAX(OBJCREATED)), '') "
            f"FROM TABLE(QSYS2.OBJECT_STATISTICS('{lib}', '*FILE')) AS X"
        )
        rf = cursor.fetchone()
        if rf:
            fp["file_count"] = int(rf[0] or 0)
            fp["file_max_created"] = _norm_ts_str(rf[1])
    except Exception as e3:
        _check_conn_error(e3)

    return fp


def _fetch_lib_object_stamps(cursor, library, log_fn=None):
    """
    Mengambil daftar sidik jari seluruh objek (*ALL) pada 1 library via QSYS2.OBJECT_STATISTICS
    (aman terhadap CCSID 65535 / SQL0332 & fallback otomatis bila RESTORE_TIMESTAMP tidak tersedia).
    """
    lib = sanitize_sysname(library)
    stamps = {}
    if not lib:
        return stamps, False

    queries = [
        (
            "SELECT OBJNAME, OBJTYPE, OBJATTRIBUTE, COALESCE(BIGINT(OBJSIZE), 0), "
            "COALESCE(CHAR(OBJCREATED), ''), COALESCE(CHAR(CHANGE_TIMESTAMP), ''), "
            "COALESCE(CHAR(RESTORE_TIMESTAMP), ''), OBJTEXT "
            f"FROM TABLE(QSYS2.OBJECT_STATISTICS('{lib}', '*ALL')) AS X",
            True,
        ),
        (
            "SELECT OBJNAME, OBJTYPE, OBJATTRIBUTE, COALESCE(BIGINT(OBJSIZE), 0), "
            "COALESCE(CHAR(OBJCREATED), ''), COALESCE(CHAR(CHANGE_TIMESTAMP), ''), "
            "COALESCE(CHAR(RESTORE_TIMESTAMP), ''), '' "
            f"FROM TABLE(QSYS2.OBJECT_STATISTICS('{lib}', '*ALL')) AS X",
            False,
        ),
        (
            "SELECT OBJNAME, OBJTYPE, OBJATTRIBUTE, COALESCE(BIGINT(OBJSIZE), 0), "
            "COALESCE(CHAR(OBJCREATED), ''), COALESCE(CHAR(CHANGE_TIMESTAMP), ''), "
            "'', '' "
            f"FROM TABLE(QSYS2.OBJECT_STATISTICS('{lib}', '*ALL')) AS X",
            False,
        ),
    ]

    rows = None
    had_text = False
    for sql_q, has_txt in queries:
        try:
            cursor.execute(sql_q)
            rows = cursor.fetchall()
            had_text = has_txt
            break
        except Exception as e:
            _check_conn_error(e)
            continue

    if rows is None:
        return stamps, False

    for r in rows:
        onm = clean_val(r[0])
        otp = clean_val(r[1])
        if not onm or not otp:
            continue
        stamps[(onm, otp)] = {
            "library": lib,
            "obj_name": onm,
            "obj_type": otp,
            "obj_attr": clean_val(r[2]),
            "obj_size": int(r[3] or 0),
            "obj_created": _norm_ts_str(r[4]),
            "obj_changed": _norm_ts_str(r[5]),
            "obj_restored": _norm_ts_str(r[6]),
            "obj_text": clean_text(r[7]).strip() if had_text else "",
        }

    if not had_text and stamps:
        out_desc = "OBJDESC"
        try:
            drop_qtemp_object_silent(cursor, f"QTEMP/{out_desc}")
            safe_qcmdexc(
                cursor,
                f"DSPOBJD OBJ({lib}/*ALL) OBJTYPE(*ALL) DETAIL(*BASIC) OUTPUT(*OUTFILE) OUTFILE(QTEMP/{out_desc})"
            )
            cursor.execute(f"SELECT ODOBNM, ODOBTP, ODOBTX FROM QTEMP.{out_desc}")
            for dr in cursor.fetchall():
                k = (clean_val(dr[0]), clean_val(dr[1]))
                if k in stamps:
                    stamps[k]["obj_text"] = clean_text(dr[2]).strip()
            had_text = True
        except Exception as e:
            if log_fn:
                log_fn(f"  [i] Fallback DSPOBJD teks ({lib}): {e}")
        finally:
            drop_qtemp_object_silent(cursor, f"QTEMP/{out_desc}")

    return stamps, had_text


def _compute_fp_from_stamps(stamps_dict):
    pgm_cnt, pgm_sz = 0, 0
    pgm_c, pgm_ch, pgm_r = "", "", ""
    file_cnt = 0
    file_c = ""
    for st in stamps_dict.values():
        tp = st["obj_type"]
        if tp in PGM_OBJECT_TYPES:
            pgm_cnt += 1
            pgm_sz += int(st.get("obj_size") or 0)
            if st["obj_created"] > pgm_c:
                pgm_c = st["obj_created"]
            if st["obj_changed"] > pgm_ch:
                pgm_ch = st["obj_changed"]
            if st["obj_restored"] > pgm_r:
                pgm_r = st["obj_restored"]
        elif tp == "*FILE":
            file_cnt += 1
            if st["obj_created"] > file_c:
                file_c = st["obj_created"]
    return {
        "pgm_count": pgm_cnt,
        "pgm_max_created": pgm_c,
        "pgm_max_changed": pgm_ch,
        "pgm_max_restored": pgm_r,
        "pgm_sum_size": pgm_sz,
        "file_count": file_cnt,
        "file_max_created": file_c,
    }


def _load_cached_lib_stamps(library):
    lib = clean_val(library)
    with _DB_LOCK:
        db = _open_rel_db()
        try:
            _ensure_rel_db_schema(db)
            m_row = db.execute(
                "SELECT has_desc, has_dbr, has_rel, pgm_count, pgm_max_created, pgm_max_changed, "
                "pgm_max_restored, pgm_sum_size, file_count, file_max_created, last_sync_at, last_sync_mode "
                "FROM lib_meta WHERE library = ?",
                (lib,),
            ).fetchone()
            s_rows = db.execute(
                "SELECT obj_name, obj_type, obj_attr, obj_size, obj_created, obj_changed, obj_restored, obj_text "
                "FROM obj_stamps WHERE library = ?",
                (lib,),
            ).fetchall()
        finally:
            db.close()

    meta = None
    if m_row:
        meta = {
            "has_desc": bool(m_row[0]),
            "has_dbr": bool(m_row[1]),
            "has_rel": bool(m_row[2]),
            "pgm_count": int(m_row[3] or 0),
            "pgm_max_created": m_row[4] or "",
            "pgm_max_changed": m_row[5] or "",
            "pgm_max_restored": m_row[6] or "",
            "pgm_sum_size": int(m_row[7] or 0),
            "file_count": int(m_row[8] or 0),
            "file_max_created": m_row[9] or "",
            "last_sync_at": m_row[10] or "",
            "last_sync_mode": m_row[11] or "",
        }
    stamps = {}
    for r in s_rows:
        stamps[(clean_val(r[0]), clean_val(r[1]))] = {
            "library": lib,
            "obj_name": clean_val(r[0]),
            "obj_type": clean_val(r[1]),
            "obj_attr": clean_val(r[2]),
            "obj_size": int(r[3] or 0),
            "obj_created": _norm_ts_str(r[4]),
            "obj_changed": _norm_ts_str(r[5]),
            "obj_restored": _norm_ts_str(r[6]),
            "obj_text": clean_text(r[7]).strip(),
        }
    return meta, stamps


def _diff_stamps_against_cache(live_stamps, cached_stamps):
    """
    Membandingkan sidik jari live AS/400 vs cache SQLite menggunakan '!=' (menangkap compile baru MAUPUN rollback):
    - *PGM / *SRVPGM / *MODULE: cek (obj_created, obj_changed, obj_restored, obj_size, obj_attr) != cached.
    - *FILE: cek HANYA (obj_created, obj_attr) != cached (abaikan OBJSIZE & CHANGE_TIMESTAMP dari transaksi PF harian!).
    - Deskripsi saja: hanya obj_text berbeda -> update desc tanpa DSPPGMREF/DSPDBR.
    - Missing (hilang): dilaporkan untuk awareness + deteksi beda otoritas (tidak dihapus otomatis di mode Upsert).
    """
    new_pgms = []
    changed_pgms = []
    new_files = []
    changed_files = []
    desc_only = []
    same_count = 0

    for key, live in live_stamps.items():
        onm, otp = key
        old = cached_stamps.get(key)
        if old is None:
            if otp in PGM_OBJECT_TYPES:
                new_pgms.append((onm, otp))
            elif otp == "*FILE":
                new_files.append((onm, otp))
            else:
                desc_only.append((onm, otp))
            continue

        if otp in PGM_OBJECT_TYPES:
            live_sig = (live["obj_created"], live["obj_changed"], live["obj_restored"], live["obj_size"], live["obj_attr"])
            old_sig = (old["obj_created"], old["obj_changed"], old["obj_restored"], old["obj_size"], old["obj_attr"])
            if live_sig != old_sig:
                changed_pgms.append((onm, otp))
            elif live["obj_text"] and live["obj_text"] != old["obj_text"]:
                desc_only.append((onm, otp))
            else:
                same_count += 1
        elif otp == "*FILE":
            live_sig = (live["obj_created"], live["obj_attr"])
            old_sig = (old["obj_created"], old["obj_attr"])
            if live_sig != old_sig:
                changed_files.append((onm, otp))
            elif live["obj_text"] and live["obj_text"] != old["obj_text"]:
                desc_only.append((onm, otp))
            else:
                same_count += 1
        else:
            if live["obj_text"] and live["obj_text"] != old["obj_text"]:
                desc_only.append((onm, otp))
            else:
                same_count += 1

    missing_objs = [k for k in cached_stamps.keys() if k not in live_stamps]
    cached_total = len(cached_stamps)
    missing_cnt = len(missing_objs)
    authority_warning = bool(
        cached_total > 0 and (missing_cnt > 50 or (missing_cnt / max(1, cached_total)) > 0.10)
    )

    return {
        "new_pgms": sorted(new_pgms),
        "changed_pgms": sorted(changed_pgms),
        "new_files": sorted(new_files),
        "changed_files": sorted(changed_files),
        "desc_only": sorted(desc_only),
        "missing_objs": sorted(missing_objs),
        "same_count": same_count,
        "authority_warning": authority_warning,
    }


def _is_aggregate_fp_synced(live_fp, meta, cached_stamp_count):
    if not live_fp.get("ok") or not meta:
        return False
    if not (meta["has_rel"] and meta["has_desc"] and meta["has_dbr"]):
        return False
    if cached_stamp_count <= 0 and (live_fp["pgm_count"] > 0 or live_fp["file_count"] > 0):
        return False
    pgm_match = (
        live_fp["pgm_count"] == meta["pgm_count"]
        and live_fp["pgm_max_created"] == meta["pgm_max_created"]
        and live_fp["pgm_max_changed"] == meta["pgm_max_changed"]
        and live_fp["pgm_sum_size"] == meta["pgm_sum_size"]
        and (not live_fp.get("has_restore_col") or live_fp["pgm_max_restored"] == meta["pgm_max_restored"])
    )
    file_match = (
        live_fp["file_count"] == meta["file_count"]
        and live_fp["file_max_created"] == meta["file_max_created"]
    )
    return pgm_match and file_match


def validate_libraries_against_as400(conn, lib_list):
    """
    Cek Validasi Read-Only (Dry-Run) antara Shared SQLite Cache vs Master AS/400:
    1. Pre-Check 1-Baris (<0.5s): bila identik -> langsung status SYNCED (0 objek ditarik!).
    2. Jika ada perbedaan -> tarik detail obj_stamps & laporkan jumlah Baru / Berubah / Deskripsi / Hilang
       beserta peringatan otoritas bila persentase objek hilang tinggi.
    """
    t0 = time.perf_counter()
    is_real_odbc = HAS_PYODBC and isinstance(conn, pyodbc.Connection)
    cursor = conn.cursor()
    results = []
    tot_delta_pgms = 0
    tot_delta_files = 0
    tot_desc_only = 0
    tot_missing = 0
    any_auth_warn = False
    any_changes = False

    try:
        for lib in lib_list:
            lb = sanitize_sysname(lib)
            if not lb:
                continue
            meta, cached_stamps = _load_cached_lib_stamps(lb)
            live_fp = _fetch_lib_aggregate_fingerprint(cursor, lb, is_real_odbc=is_real_odbc)

            if not live_fp.get("ok") and live_fp.get("error"):
                results.append({
                    "lib": lb,
                    "status": "QUERY_ERROR",
                    "status_label": f"Gagal Query AS/400: {str(live_fp['error']).splitlines()[0][:65]}",
                    "precheck_hit": False,
                    "same_count": len(cached_stamps),
                    "new_pgms": 0, "changed_pgms": 0, "new_files": 0, "changed_files": 0,
                    "desc_only": 0, "missing_count": 0, "authority_warning": False,
                    "sample_changes": [], "sample_missing": [],
                    "recommended_action": "CHECK_AUTHORITY",
                    "last_sync_at": (meta or {}).get("last_sync_at", ""),
                })
                any_auth_warn = True
                continue

            if not meta or not (meta["has_rel"] and meta["has_desc"] and meta["has_dbr"]):
                any_changes = True
                results.append({
                    "lib": lb,
                    "status": "NOT_CACHED",
                    "status_label": "Belum Di-Sync",
                    "precheck_hit": False,
                    "same_count": 0,
                    "new_pgms": live_fp["pgm_count"],
                    "changed_pgms": 0,
                    "new_files": live_fp["file_count"],
                    "changed_files": 0,
                    "desc_only": 0,
                    "missing_count": 0,
                    "authority_warning": False,
                    "sample_changes": [],
                    "sample_missing": [],
                    "recommended_action": "DELTA_UPSERT",
                    "last_sync_at": (meta or {}).get("last_sync_at", ""),
                })
                tot_delta_pgms += live_fp["pgm_count"]
                tot_delta_files += live_fp["file_count"]
                continue

            if _is_aggregate_fp_synced(live_fp, meta, len(cached_stamps)):
                results.append({
                    "lib": lb,
                    "status": "SYNCED",
                    "status_label": "100% Sinkron (Pre-Check 1-Baris)",
                    "precheck_hit": True,
                    "same_count": len(cached_stamps),
                    "new_pgms": 0,
                    "changed_pgms": 0,
                    "new_files": 0,
                    "changed_files": 0,
                    "desc_only": 0,
                    "missing_count": 0,
                    "authority_warning": False,
                    "sample_changes": [],
                    "sample_missing": [],
                    "recommended_action": "NONE",
                    "last_sync_at": meta.get("last_sync_at", ""),
                })
                continue

            live_stamps, _ = _fetch_lib_object_stamps(cursor, lb)
            diff = _diff_stamps_against_cache(live_stamps, cached_stamps)
            n_pg = len(diff["new_pgms"])
            c_pg = len(diff["changed_pgms"])
            n_fl = len(diff["new_files"])
            c_fl = len(diff["changed_files"])
            d_on = len(diff["desc_only"])
            m_cn = len(diff["missing_objs"])
            has_no_base = (len(cached_stamps) == 0)

            delta_total = n_pg + c_pg + n_fl + c_fl + d_on
            if delta_total == 0 and m_cn == 0:
                st_code = "SYNCED"
                st_lbl = "100% Sinkron"
                rec_act = "NONE"
            elif has_no_base:
                st_code = "NO_BASELINE"
                st_lbl = "Perlu Baseline Stamp (1x Delta)"
                rec_act = "DELTA_UPSERT"
                any_changes = True
            elif delta_total > 0:
                st_code = "DELTA_NEEDED"
                st_lbl = f"Ada Perubahan (+{n_pg + n_fl} baru · ~{c_pg + c_fl} ubah)"
                rec_act = "DELTA_UPSERT"
                any_changes = True
            else:
                st_code = "MISSING_ONLY"
                st_lbl = f"{m_cn} objek tidak terlihat di AS/400"
                rec_act = "CHECK_AUTHORITY" if diff["authority_warning"] else "PRUNE_OPTIONAL"

            if diff["authority_warning"]:
                any_auth_warn = True
            tot_delta_pgms += (n_pg + c_pg)
            tot_delta_files += (n_fl + c_fl)
            tot_desc_only += d_on
            tot_missing += m_cn

            sample_chg = (
                [f"+{nm} ({tp})" for nm, tp in diff["new_pgms"][:12]]
                + [f"~{nm} ({tp})" for nm, tp in diff["changed_pgms"][:12]]
                + [f"+{nm} (*FILE)" for nm, _ in diff["new_files"][:8]]
                + [f"~{nm} (*FILE)" for nm, _ in diff["changed_files"][:8]]
            )[:25]
            sample_miss = [f"-{nm} ({tp})" for nm, tp in diff["missing_objs"][:15]]

            results.append({
                "lib": lb,
                "status": st_code,
                "status_label": st_lbl,
                "precheck_hit": False,
                "same_count": diff["same_count"],
                "new_pgms": n_pg,
                "changed_pgms": c_pg,
                "new_files": n_fl,
                "changed_files": c_fl,
                "desc_only": d_on,
                "missing_count": m_cn,
                "authority_warning": diff["authority_warning"],
                "sample_changes": sample_chg,
                "sample_missing": sample_miss,
                "recommended_action": rec_act,
                "last_sync_at": meta.get("last_sync_at", ""),
            })
    finally:
        _close_cursor_silent(cursor)

    return {
        "libraries": results,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
        "any_changes": any_changes,
        "total_delta_pgms": tot_delta_pgms,
        "total_delta_files": tot_delta_files,
        "total_desc_only": tot_desc_only,
        "total_missing": tot_missing,
        "authority_warning": any_auth_warn,
        "checked_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def _fetch_dbr_rows_for_lib(cursor, library, log_fn=None):
    """
    Fast-Path PF -> LF via tabel cross-reference OS QSYS.QADBFDEP (UNION index-friendly, menangkap LF lintas library!),
    otomatis fallback ke DSPDBR FILE(LIB/*ALL) jika akses QADBFDEP dibatasi.
    """
    lib = sanitize_sysname(library)
    rows_out = []
    seen = set()
    if not lib:
        return rows_out, "NONE"

    try:
        cursor.execute(
            f"SELECT DBFLIB, DBFFIL, DBFLDP, DBFFDP FROM QSYS.QADBFDEP WHERE DBFLIB = '{lib}' "
            "UNION "
            f"SELECT DBFLIB, DBFFIL, DBFLDP, DBFFDP FROM QSYS.QADBFDEP WHERE DBFLDP = '{lib}'"
        )
        for row in cursor.fetchall():
            pf_lib = clean_val(row[0]) or lib
            pf_name = clean_val(row[1])
            lf_lib = clean_val(row[2]) or lib
            lf_name = clean_val(row[3])
            if pf_name and lf_name and lf_name != pf_name:
                key = (pf_lib, pf_name, lf_lib, lf_name)
                if key not in seen:
                    seen.add(key)
                    rows_out.append(key)
        if log_fn:
            log_fn(f"  [✔] QSYS.QADBFDEP (Fast SQL): {len(rows_out)} relasi PF -> LF.")
        return rows_out, "QADBFDEP"
    except Exception as e1:
        _check_conn_error(e1)
        if log_fn:
            log_fn(f"  [i] QADBFDEP tidak tersedia ({str(e1).splitlines()[0][:80]}), fallback ke DSPDBR...")

    safe_qlib = re.sub(r"[^A-Z0-9]", "X", lib)[:6] or "LIB"
    out_dbr = f"DBR_{safe_qlib}"
    try:
        drop_qtemp_object_silent(cursor, f"QTEMP/{out_dbr}")
        try:
            safe_qcmdexc(cursor, f"DSPDBR FILE({lib}/*ALL) OUTPUT(*OUTFILE) OUTFILE(QTEMP/{out_dbr})")
        except Exception as e2:
            if log_fn:
                log_fn(f"  [!] Info DSPDBR: {e2}")
        try:
            cursor.execute(f"SELECT WHRLI, WHRFI, WHRELI, WHREFI FROM QTEMP.{out_dbr}")
            for row in cursor.fetchall():
                pf_lib = clean_val(row[0]) or lib
                pf_name = clean_val(row[1])
                lf_lib = clean_val(row[2]) or lib
                lf_name = clean_val(row[3])
                if pf_name and lf_name and lf_name != pf_name:
                    key = (pf_lib, pf_name, lf_lib, lf_name)
                    if key not in seen:
                        seen.add(key)
                        rows_out.append(key)
        except Exception as e3:
            if log_fn:
                log_fn(f"  [i] Info QTEMP.{out_dbr}: {e3}")
    finally:
        drop_qtemp_object_silent(cursor, f"QTEMP/{out_dbr}")

    if log_fn:
        log_fn(f"  [✔] DSPDBR: {len(rows_out)} relasi PF -> LF.")
    return rows_out, "DSPDBR"


def _fetch_pgmref_rows_for_lib(cursor, library, scope_libs, pgm_names=None, desc_map=None, log_fn=None, is_real_odbc=False, dsp_pgm_names=None):
    """
    v8.6/v9.0: Menarik referensi program (*PGM/*SRVPGM/*MODULE) + ILE Bound Modules/SrvPgm untuk 1 library
    atau khusus subset pgm_names (Delta Sync):
    1. PRIMARY: DSPPGMREF selektif (OUTMBR *REPLACE/*ADD -> 1x SELECT 6-kolom) untuk delta <=100 program,
       atau bulk PGM(LIB/*ALL) OBJTYPE(*ALL) untuk full / >100 perubahan — 100% akurat mencatat *VARIABLE & WHFUSG!
    2. FALLBACK: QSYS2.PROGRAM_REFERENCES jika DSPPGMREF gagal/dibatasi otoritas perintah.
    3. ILE QSYS2.BOUND_MODULE_INFO & QSYS2.BOUND_SRVPGM_INFO (filtered IN (...) pada mode delta).
    4. Setiap blok error memeriksa _check_conn_error() agar koneksi putus langsung membatalkan transaksi ACID.
    """
    lib = sanitize_sysname(library)
    new_records = []
    seen_rel = set()
    desc_map = desc_map or {}

    with _REL_INDEX_LOCK:
        desc_snap = dict(DESC_CACHE)
        desc_typed_snap = dict(DESC_CACHE_TYPED)

    def _desc(lb_arg, obj_arg, typ_arg=""):
        ul, uo, ut = clean_val(lb_arg), clean_val(obj_arg), clean_val(typ_arg)
        if ul == lib and (uo, ut) in desc_map:
            return desc_map[(uo, ut)]
        if ul == lib and (uo, "") in desc_map:
            return desc_map[(uo, "")]
        if ul and ul not in DYNAMIC_LIBS and not ul.startswith("*"):
            if ut and (ul, uo, ut) in desc_typed_snap:
                return desc_typed_snap[(ul, uo, ut)]
            if (ul, uo) in desc_snap:
                return desc_snap[(ul, uo)]
        for slb in scope_libs:
            if ut and (slb, uo, ut) in desc_typed_snap:
                return desc_typed_snap[(slb, uo, ut)]
            if (slb, uo) in desc_snap:
                return desc_snap[(slb, uo)]
        return ""

    def add_record(src_lib, src_pgm, tgt_lib, tgt_obj, obj_typ, usage_str):
        key = (src_lib, src_pgm, tgt_lib, tgt_obj, obj_typ, usage_str)
        if key in seen_rel:
            return
        seen_rel.add(key)
        new_records.append((
            src_lib, src_pgm, _desc(src_lib, src_pgm),
            tgt_lib, tgt_obj, _desc(tgt_lib, tgt_obj, obj_typ),
            obj_typ, usage_str,
        ))

    is_delta = bool(pgm_names)
    clean_pgms = sorted({sanitize_sysname(p) for p in (pgm_names or []) if sanitize_sysname(p)})
    clean_dsp_pgms = (
        sorted({sanitize_sysname(p) for p in dsp_pgm_names if sanitize_sysname(p)})
        if dsp_pgm_names is not None else clean_pgms
    )

    # --- 1. PRIMARY: Proven DSPPGMREF (Selektif Delta *REPLACE/*ADD atau Bulk *ALL) ---
    used_dsppgmref = False
    safe_qlib = re.sub(r"[^A-Z0-9]", "X", lib) or "LIB"
    out_all = f"RDLT_{safe_qlib[:5]}" if is_delta else f"REF_{safe_qlib[:6]}"
    qtemp_sel_sql = (
        f"SELECT WHLIB, WHPNAM, WHLNAM, WHFNAM, WHOTYP, WHFUSG FROM QTEMP.{out_all}"
        if is_real_odbc else f"SELECT * FROM QTEMP.{out_all}"
    )
    if (not is_delta) or clean_dsp_pgms:
        try:
            drop_qtemp_object_silent(cursor, f"QTEMP/{out_all}")
            if is_delta:
                created_mbr = False
                for pgm in clean_dsp_pgms:
                    mbr_opt = "*ADD" if created_mbr else "*REPLACE"
                    try:
                        safe_qcmdexc(
                            cursor,
                            f"DSPPGMREF PGM({lib}/{pgm}) OUTPUT(*OUTFILE) OUTFILE(QTEMP/{out_all}) "
                            f"OUTMBR(*FIRST {mbr_opt}) OBJTYPE(*ALL)"
                        )
                        created_mbr = True
                    except Exception as e_d1:
                        _check_conn_error(e_d1)
                        try:
                            safe_qcmdexc(
                                cursor,
                                f"DSPPGMREF PGM({lib}/{pgm}) OUTPUT(*OUTFILE) OUTFILE(QTEMP/{out_all}) "
                                f"OUTMBR(*FIRST {mbr_opt})"
                            )
                            created_mbr = True
                        except Exception as e_d2:
                            _check_conn_error(e_d2)
            else:
                try:
                    safe_qcmdexc(
                        cursor,
                        f"DSPPGMREF PGM({lib}/*ALL) OUTPUT(*OUTFILE) OUTFILE(QTEMP/{out_all}) OBJTYPE(*ALL)"
                    )
                except Exception as e_cmd:
                    _check_conn_error(e_cmd)
                    if log_fn:
                        log_fn(f"  [!] Catatan DSPPGMREF: {e_cmd}")

            rows = None
            columns = []
            try:
                cursor.execute(qtemp_sel_sql)
                columns = [c[0].upper() for c in (cursor.description or [])]
                rows = cursor.fetchall()
                if rows or columns:
                    used_dsppgmref = True
            except Exception as e_sel:
                _check_conn_error(e_sel)
                if is_real_odbc:
                    try:
                        cursor.execute(f"SELECT * FROM QTEMP.{out_all}")
                        columns = [c[0].upper() for c in (cursor.description or [])]
                        rows = cursor.fetchall()
                        if rows or columns:
                            used_dsppgmref = True
                    except Exception as e_sel2:
                        _check_conn_error(e_sel2)
                        rows = None
                else:
                    rows = None

            if not rows and not is_delta and not used_dsppgmref:
                try:
                    drop_qtemp_object_silent(cursor, f"QTEMP/{out_all}")
                    safe_qcmdexc(cursor, f"DSPPGMREF PGM({lib}/*ALL) OUTPUT(*OUTFILE) OUTFILE(QTEMP/{out_all})")
                    cursor.execute(qtemp_sel_sql)
                    columns = [c[0].upper() for c in (cursor.description or [])]
                    rows = cursor.fetchall()
                    if rows or columns:
                        used_dsppgmref = True
                except Exception as e2:
                    _check_conn_error(e2)
                    if log_fn:
                        log_fn(f"  [i] Info QTEMP.{out_all}: {e2}")

            if rows is not None and used_dsppgmref:
                i_src_lib = columns.index("WHLIB") if "WHLIB" in columns else 0
                i_src_pgm = columns.index("WHPNAM") if "WHPNAM" in columns else 1
                i_tgt_lib = columns.index("WHLNAM") if "WHLNAM" in columns else -1
                i_tgt_obj = columns.index("WHFNAM") if "WHFNAM" in columns else -1
                i_obj_typ = columns.index("WHOTYP") if "WHOTYP" in columns else -1
                i_usg = columns.index("WHFUSG") if "WHFUSG" in columns else -1
                cnt_ref = 0
                for r in rows:
                    src_lib = clean_val(r[i_src_lib]) if i_src_lib != -1 and r[i_src_lib] else lib
                    src_pgm = clean_val(r[i_src_pgm]) if i_src_pgm != -1 else ""
                    tgt_lib = clean_val(r[i_tgt_lib]) if i_tgt_lib != -1 and r[i_tgt_lib] else "*LIBL"
                    tgt_obj = clean_val(r[i_tgt_obj]) if i_tgt_obj != -1 else ""
                    obj_typ = clean_val(r[i_obj_typ]) if i_obj_typ != -1 else ""
                    usg_raw = r[i_usg] if i_usg != -1 and r[i_usg] is not None else 0
                    if src_pgm and tgt_obj and tgt_obj != "*EXPR":
                        usage_str = translate_file_usage_rel(usg_raw) if obj_typ == "*FILE" else "Call / Bound"
                        add_record(src_lib, src_pgm, tgt_lib, tgt_obj, obj_typ, usage_str)
                        cnt_ref += 1
                if log_fn:
                    mode_tag = f"Delta {len(clean_dsp_pgms)} PGM" if is_delta else "Bulk *ALL"
                    log_fn(f"  [✔] DSPPGMREF ({mode_tag}): {cnt_ref} baris valid.")
        finally:
            drop_qtemp_object_silent(cursor, f"QTEMP/{out_all}")

    # --- 2. FALLBACK SQL: QSYS2.PROGRAM_REFERENCES bila DSPPGMREF tidak tersedia ---
    if not used_dsppgmref:
        try:
            cnt_sql = 0
            if is_delta and clean_pgms:
                for ci in range(0, len(clean_pgms), 50):
                    chunk = clean_pgms[ci:ci + 50]
                    in_p = ", ".join(f"'{p}'" for p in chunk)
                    cursor.execute(
                        "SELECT PROGRAM_LIBRARY, PROGRAM_NAME, REFERENCED_OBJECT_LIBRARY, "
                        "REFERENCED_OBJECT, REFERENCED_OBJECT_TYPE, FILE_USAGE "
                        f"FROM QSYS2.PROGRAM_REFERENCES WHERE PROGRAM_LIBRARY = '{lib}' AND PROGRAM_NAME IN ({in_p})"
                    )
                    for r in cursor.fetchall():
                        sl = clean_val(r[0]) or lib
                        sp = clean_val(r[1])
                        tl = clean_val(r[2]) or "*LIBL"
                        to = clean_val(r[3])
                        ot = clean_val(r[4])
                        fu = r[5]
                        if sp and to and to != "*EXPR":
                            usg = translate_file_usage_rel(fu) if ot == "*FILE" else "Call / Bound"
                            add_record(sl, sp, tl, to, ot, usg)
                            cnt_sql += 1
            else:
                cursor.execute(
                    "SELECT PROGRAM_LIBRARY, PROGRAM_NAME, REFERENCED_OBJECT_LIBRARY, "
                    "REFERENCED_OBJECT, REFERENCED_OBJECT_TYPE, FILE_USAGE "
                    f"FROM QSYS2.PROGRAM_REFERENCES WHERE PROGRAM_LIBRARY = '{lib}'"
                )
                for r in cursor.fetchall():
                    sl = clean_val(r[0]) or lib
                    sp = clean_val(r[1])
                    tl = clean_val(r[2]) or "*LIBL"
                    to = clean_val(r[3])
                    ot = clean_val(r[4])
                    fu = r[5]
                    if sp and to and to != "*EXPR":
                        usg = translate_file_usage_rel(fu) if ot == "*FILE" else "Call / Bound"
                        add_record(sl, sp, tl, to, ot, usg)
                        cnt_sql += 1
            if cnt_sql and log_fn:
                log_fn(f"  [✔] QSYS2.PROGRAM_REFERENCES (Fallback SQL): {cnt_sql} baris valid.")
        except Exception as e_fast:
            _check_conn_error(e_fast)

    # --- 3. ILE Bound Modules & Service Programs ---
    try:
        cnt_mod = 0
        if is_delta and clean_pgms:
            for ci in range(0, len(clean_pgms), 50):
                in_p = ", ".join(f"'{p}'" for p in clean_pgms[ci:ci + 50])
                cursor.execute(
                    "SELECT PROGRAM_LIBRARY, PROGRAM_NAME, BOUND_MODULE_LIBRARY, BOUND_MODULE "
                    f"FROM QSYS2.BOUND_MODULE_INFO WHERE PROGRAM_LIBRARY = '{lib}' AND PROGRAM_NAME IN ({in_p})"
                )
                for r in cursor.fetchall():
                    sl, sp = clean_val(r[0]) or lib, clean_val(r[1])
                    tl, to = clean_val(r[2]) or "*LIBL", clean_val(r[3])
                    if sp and to and to != sp:
                        add_record(sl, sp, tl, to, "*MODULE", "Bound Module (ILE)")
                        cnt_mod += 1
        else:
            cursor.execute(
                "SELECT PROGRAM_LIBRARY, PROGRAM_NAME, BOUND_MODULE_LIBRARY, BOUND_MODULE "
                f"FROM QSYS2.BOUND_MODULE_INFO WHERE PROGRAM_LIBRARY = '{lib}'"
            )
            for r in cursor.fetchall():
                sl, sp = clean_val(r[0]) or lib, clean_val(r[1])
                tl, to = clean_val(r[2]) or "*LIBL", clean_val(r[3])
                if sp and to and to != sp:
                    add_record(sl, sp, tl, to, "*MODULE", "Bound Module (ILE)")
                    cnt_mod += 1
        if cnt_mod and log_fn:
            log_fn(f"  [✔] ILE Bound Modules: {cnt_mod} relasi.")
    except Exception as e_mod:
        _check_conn_error(e_mod)

    try:
        cnt_srv = 0
        if is_delta and clean_pgms:
            for ci in range(0, len(clean_pgms), 50):
                in_p = ", ".join(f"'{p}'" for p in clean_pgms[ci:ci + 50])
                cursor.execute(
                    "SELECT PROGRAM_LIBRARY, PROGRAM_NAME, BOUND_SERVICE_PROGRAM_LIBRARY, BOUND_SERVICE_PROGRAM "
                    f"FROM QSYS2.BOUND_SRVPGM_INFO WHERE PROGRAM_LIBRARY = '{lib}' AND PROGRAM_NAME IN ({in_p})"
                )
                for r in cursor.fetchall():
                    sl, sp = clean_val(r[0]) or lib, clean_val(r[1])
                    tl, to = clean_val(r[2]) or "*LIBL", clean_val(r[3])
                    if sp and to and to != sp:
                        add_record(sl, sp, tl, to, "*SRVPGM", "Bound SrvPgm (ILE)")
                        cnt_srv += 1
        else:
            cursor.execute(
                "SELECT PROGRAM_LIBRARY, PROGRAM_NAME, BOUND_SERVICE_PROGRAM_LIBRARY, BOUND_SERVICE_PROGRAM "
                f"FROM QSYS2.BOUND_SRVPGM_INFO WHERE PROGRAM_LIBRARY = '{lib}'"
            )
            for r in cursor.fetchall():
                sl, sp = clean_val(r[0]) or lib, clean_val(r[1])
                tl, to = clean_val(r[2]) or "*LIBL", clean_val(r[3])
                if sp and to and to != sp:
                    add_record(sl, sp, tl, to, "*SRVPGM", "Bound SrvPgm (ILE)")
                    cnt_srv += 1
        if cnt_srv and log_fn:
            log_fn(f"  [✔] ILE Bound SrvPgm: {cnt_srv} relasi.")
    except Exception as e_srv:
        _check_conn_error(e_srv)

    return new_records


def sync_delta_library_sqlite(conn, library, scope_libs, log_fn=None):
    """
    v8.5/v9.0 Delta Upsert Sync (Super Cepat & Anti-Hapus Otomatis):
    1. Pre-check 1-baris (<0.5s): bila identik -> langsung SKIP!
    2. Diff sidik jari objek -> ambil relasi HANYA untuk program baru/berubah (<=100),
       otomatis fallback bulk bila >100 program berubah.
    3. DBR hanya ditarik jika ada *FILE baru/berubah atau belum punya DBR.
    4. Upsert hanya stamp/deskripsi objek yang baru/berubah & commit ACID 1 transaksi ke SQLite.
    5. Upsert-Only: tidak pernah menghapus objek hilang otomatis (aman terhadap beda otoritas user LAN).
    """
    lib = sanitize_sysname(library)
    if not lib or conn is None:
        return {"skipped": True, "updated_pgms": 0}
    is_real_odbc = HAS_PYODBC and isinstance(conn, pyodbc.Connection)
    cursor = conn.cursor()

    try:
        meta, cached_stamps = _load_cached_lib_stamps(lib)
        live_fp = _fetch_lib_aggregate_fingerprint(cursor, lib, is_real_odbc=is_real_odbc)

        if _is_aggregate_fp_synced(live_fp, meta, len(cached_stamps)):
            if log_fn:
                log_fn(f"[DELTA] '{lib}' ✔ 100% SINKRON (Pre-Check 1-baris · 0 objek ditarik).")
            return {"skipped": True, "updated_pgms": 0}

        if log_fn:
            log_fn(f"[DELTA] Memeriksa perubahan objek pada '{lib}' via QSYS2.OBJECT_STATISTICS...")
        live_stamps, _ = _fetch_lib_object_stamps(cursor, lib, log_fn=log_fn)
        if not live_stamps and not live_fp.get("ok"):
            if log_fn:
                log_fn(f"  [!] OBJECT_STATISTICS kosong/gagal untuk '{lib}', menjalankan Full Sync fallback...")
            sync_full_library_sqlite(conn, lib, scope_libs, log_fn=log_fn)
            return {"skipped": False, "updated_pgms": -1}

        diff = _diff_stamps_against_cache(live_stamps, cached_stamps)
        has_baseline = len(cached_stamps) > 0
        changed_pgm_set = {nm for nm, _ in diff["changed_pgms"]}
        live_has_any_pgm = any(st["obj_type"] in PGM_OBJECT_TYPES for st in live_stamps.values())
        delta_pgm_names = sorted({nm for nm, _ in (diff["new_pgms"] + diff["changed_pgms"])})
        delta_dsp_pgms = sorted({nm for nm, tp in (diff["new_pgms"] + diff["changed_pgms"]) if tp != "*MODULE"})
        delta_file_cnt = len(diff["new_files"]) + len(diff["changed_files"])
        desc_only_cnt = len(diff["desc_only"])
        need_full_rel = live_has_any_pgm and (not meta or not meta["has_rel"] or len(delta_pgm_names) > DELTA_BULK_THRESHOLD)
        need_dbr = (not meta or not meta["has_dbr"] or delta_file_cnt > 0)

        if log_fn:
            log_fn(
                f"  [i] Hasil Validasi '{lib}': {diff['same_count']} sama · "
                f"+{len(diff['new_pgms'])} PGM baru · ~{len(diff['changed_pgms'])} PGM berubah · "
                f"+/-{delta_file_cnt} FILE · {desc_only_cnt} desc saja"
                + (f" · {len(diff['missing_objs'])} tidak terlihat (aman, tidak dihapus)" if diff["missing_objs"] else "")
            )
            if diff["authority_warning"]:
                log_fn(f"  [!] PERINGATAN OTORITAS: {len(diff['missing_objs'])} objek cache tidak terlihat oleh user ini — mode Upsert-Only menjaga data lama tetap utuh.")

        desc_map = {}
        for (onm, otp), st in live_stamps.items():
            if st["obj_text"]:
                desc_map[(onm, otp)] = st["obj_text"]
                desc_map.setdefault((onm, ""), st["obj_text"])

        dbr_rows = None
        if need_dbr:
            dbr_rows, _ = _fetch_dbr_rows_for_lib(cursor, lib, log_fn=log_fn)

        rel_rows = []
        if need_full_rel:
            if log_fn and len(delta_pgm_names) > DELTA_BULK_THRESHOLD:
                log_fn(f"  [i] {len(delta_pgm_names)} program berubah (>{DELTA_BULK_THRESHOLD}) -> auto-fallback Bulk *ALL...")
            rel_rows = _fetch_pgmref_rows_for_lib(
                cursor, lib, scope_libs, pgm_names=None, desc_map=desc_map, log_fn=log_fn, is_real_odbc=is_real_odbc
            )
        elif delta_pgm_names:
            rel_rows = _fetch_pgmref_rows_for_lib(
                cursor, lib, scope_libs, pgm_names=delta_pgm_names, desc_map=desc_map, log_fn=log_fn,
                is_real_odbc=is_real_odbc, dsp_pgm_names=delta_dsp_pgms
            )
    finally:
        _close_cursor_silent(cursor)

    eff_fp = live_fp if live_fp.get("ok") else _compute_fp_from_stamps(live_stamps)
    now_s = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    dirty_keys = (
        None if not has_baseline else (
            set(diff["new_pgms"]) | set(diff["changed_pgms"])
            | set(diff["new_files"]) | set(diff["changed_files"]) | set(diff["desc_only"])
        )
    )
    dirty_stamps = list(live_stamps.values()) if dirty_keys is None else [live_stamps[k] for k in dirty_keys if k in live_stamps]

    with _DB_LOCK:
        db = _open_rel_db()
        try:
            _ensure_rel_db_schema(db)
            with db:
                if dirty_stamps:
                    db.executemany(
                        "INSERT OR REPLACE INTO obj_desc (library, obj_name, obj_type, obj_desc) VALUES (?, ?, ?, ?)",
                        [(lib, st["obj_name"], st["obj_type"], st["obj_text"]) for st in dirty_stamps],
                    )

                if dbr_rows:
                    db.executemany(
                        "INSERT OR IGNORE INTO dbr_rel (pf_lib, pf_name, lf_lib, lf_name) VALUES (?, ?, ?, ?)",
                        dbr_rows,
                    )

                if need_full_rel:
                    scanned_pgms = sorted({r[1] for r in rel_rows if r[0] == lib} | set(delta_pgm_names))
                    if scanned_pgms:
                        db.executemany(
                            "DELETE FROM impact_rel WHERE source_lib = ? AND source_pgm = ?",
                            [(lib, sp) for sp in scanned_pgms],
                        )
                    var_clear_pgms = [sp for sp in scanned_pgms if has_baseline and sp in changed_pgm_set]
                    if var_clear_pgms:
                        db.executemany(
                            "DELETE FROM var_trace WHERE source_lib = ? AND source_pgm = ?",
                            [(lib, sp) for sp in var_clear_pgms],
                        )
                    if rel_rows:
                        db.executemany(
                            "INSERT OR REPLACE INTO impact_rel "
                            "(source_lib, source_pgm, source_desc, target_lib, target_obj, target_desc, object_type, file_usage) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            rel_rows,
                        )
                elif delta_pgm_names:
                    db.executemany(
                        "DELETE FROM impact_rel WHERE source_lib = ? AND source_pgm = ?",
                        [(lib, sp) for sp in delta_pgm_names],
                    )
                    var_clear_pgms = [sp for sp in delta_pgm_names if has_baseline and sp in changed_pgm_set]
                    if var_clear_pgms:
                        db.executemany(
                            "DELETE FROM var_trace WHERE source_lib = ? AND source_pgm = ?",
                            [(lib, sp) for sp in var_clear_pgms],
                        )
                    if rel_rows:
                        db.executemany(
                            "INSERT OR REPLACE INTO impact_rel "
                            "(source_lib, source_pgm, source_desc, target_lib, target_obj, target_desc, object_type, file_usage) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            rel_rows,
                        )

                if dirty_stamps:
                    db.executemany(
                        "INSERT OR REPLACE INTO obj_stamps "
                        "(library, obj_name, obj_type, obj_attr, obj_size, obj_created, obj_changed, obj_restored, obj_text) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        [
                            (
                                lib, st["obj_name"], st["obj_type"], st["obj_attr"],
                                st["obj_size"], st["obj_created"], st["obj_changed"], st["obj_restored"], st["obj_text"],
                            )
                            for st in dirty_stamps
                        ],
                    )

                if diff["authority_warning"] and meta:
                    save_fp = meta
                else:
                    save_fp = eff_fp
                db.execute(
                    "INSERT OR REPLACE INTO lib_meta "
                    "(library, has_desc, has_dbr, has_rel, pgm_count, pgm_max_created, pgm_max_changed, "
                    "pgm_max_restored, pgm_sum_size, file_count, file_max_created, last_sync_at, last_sync_mode) "
                    "VALUES (?, 1, 1, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        lib, save_fp["pgm_count"], save_fp["pgm_max_created"], save_fp["pgm_max_changed"],
                        save_fp["pgm_max_restored"], save_fp["pgm_sum_size"],
                        save_fp["file_count"], save_fp["file_max_created"], now_s,
                        "DELTA_AUTH_SAFE" if diff["authority_warning"] else ("DELTA_BULK" if need_full_rel else "DELTA_UPSERT"),
                    ),
                )
        finally:
            db.close()

    if log_fn:
        log_fn(f"  [✔] ACID Commit '{lib}' selesai ke {REL_SQLITE_FILENAME}.")
    return {"skipped": False, "updated_pgms": len(delta_pgm_names)}


def sync_full_library_sqlite(conn, library, scope_libs, log_fn=None):
    """
    Full Re-Sync & Prune untuk 1 library:
    Menarik seluruh data dari AS/400 dulu, lalu mengganti isi library pada SQLite dalam 1 transaksi ACID
    (bila koneksi putus di tengah jalan, cache lama tetap utuh 100%).
    """
    lib = sanitize_sysname(library)
    if not lib or conn is None:
        return
    is_real_odbc = HAS_PYODBC and isinstance(conn, pyodbc.Connection)
    cursor = conn.cursor()

    try:
        if log_fn:
            log_fn(f"[FULL] Sinkronisasi penuh & prune untuk '{lib}'...")

        live_fp = _fetch_lib_aggregate_fingerprint(cursor, lib, is_real_odbc=is_real_odbc)
        live_stamps, _ = _fetch_lib_object_stamps(cursor, lib, log_fn=log_fn)

        if not live_stamps:
            out_desc = "OBJDESC"
            try:
                drop_qtemp_object_silent(cursor, f"QTEMP/{out_desc}")
                safe_qcmdexc(
                    cursor,
                    f"DSPOBJD OBJ({lib}/*ALL) OBJTYPE(*ALL) DETAIL(*BASIC) OUTPUT(*OUTFILE) OUTFILE(QTEMP/{out_desc})"
                )
                cursor.execute(f"SELECT ODOBNM, ODOBTP, ODOBTX FROM QTEMP.{out_desc}")
                for row in cursor.fetchall():
                    onm, otp = clean_val(row[0]), clean_val(row[1])
                    if onm and otp:
                        live_stamps[(onm, otp)] = {
                            "library": lib, "obj_name": onm, "obj_type": otp, "obj_attr": "",
                            "obj_size": 0, "obj_created": "", "obj_changed": "", "obj_restored": "",
                            "obj_text": clean_text(row[2]).strip(),
                        }
            except Exception as e:
                if log_fn:
                    log_fn(f"  [!] Fallback DSPOBJD '{lib}': {e}")
            finally:
                drop_qtemp_object_silent(cursor, f"QTEMP/{out_desc}")

        desc_map = {}
        for (onm, otp), st in live_stamps.items():
            if st["obj_text"]:
                desc_map[(onm, otp)] = st["obj_text"]
                desc_map.setdefault((onm, ""), st["obj_text"])

        dbr_rows, _ = _fetch_dbr_rows_for_lib(cursor, lib, log_fn=log_fn)
        rel_rows = _fetch_pgmref_rows_for_lib(
            cursor, lib, scope_libs, pgm_names=None, desc_map=desc_map, log_fn=log_fn, is_real_odbc=is_real_odbc
        )
    finally:
        _close_cursor_silent(cursor)

    eff_fp = live_fp if live_fp.get("ok") else _compute_fp_from_stamps(live_stamps)
    now_s = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with _DB_LOCK:
        db = _open_rel_db()
        try:
            _ensure_rel_db_schema(db)
            with db:
                db.execute("DELETE FROM obj_desc WHERE library = ?", (lib,))
                db.execute("DELETE FROM dbr_rel WHERE pf_lib = ? OR lf_lib = ?", (lib, lib))
                db.execute("DELETE FROM impact_rel WHERE source_lib = ?", (lib,))
                db.execute("DELETE FROM var_trace WHERE source_lib = ?", (lib,))
                db.execute("DELETE FROM obj_stamps WHERE library = ?", (lib,))

                if live_stamps:
                    db.executemany(
                        "INSERT OR REPLACE INTO obj_desc (library, obj_name, obj_type, obj_desc) VALUES (?, ?, ?, ?)",
                        [(lib, st["obj_name"], st["obj_type"], st["obj_text"]) for st in live_stamps.values()],
                    )
                    db.executemany(
                        "INSERT OR REPLACE INTO obj_stamps "
                        "(library, obj_name, obj_type, obj_attr, obj_size, obj_created, obj_changed, obj_restored, obj_text) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        [
                            (
                                lib, st["obj_name"], st["obj_type"], st["obj_attr"],
                                st["obj_size"], st["obj_created"], st["obj_changed"], st["obj_restored"], st["obj_text"],
                            )
                            for st in live_stamps.values()
                        ],
                    )
                if dbr_rows:
                    db.executemany(
                        "INSERT OR IGNORE INTO dbr_rel (pf_lib, pf_name, lf_lib, lf_name) VALUES (?, ?, ?, ?)",
                        dbr_rows,
                    )
                if rel_rows:
                    db.executemany(
                        "INSERT OR REPLACE INTO impact_rel "
                        "(source_lib, source_pgm, source_desc, target_lib, target_obj, target_desc, object_type, file_usage) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        rel_rows,
                    )
                db.execute(
                    "INSERT OR REPLACE INTO lib_meta "
                    "(library, has_desc, has_dbr, has_rel, pgm_count, pgm_max_created, pgm_max_changed, "
                    "pgm_max_restored, pgm_sum_size, file_count, file_max_created, last_sync_at, last_sync_mode) "
                    "VALUES (?, 1, 1, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        lib, eff_fp["pgm_count"], eff_fp["pgm_max_created"], eff_fp["pgm_max_changed"],
                        eff_fp["pgm_max_restored"], eff_fp["pgm_sum_size"],
                        eff_fp["file_count"], eff_fp["file_max_created"], now_s, "FULL_PRUNE",
                    ),
                )
        finally:
            db.close()

    if log_fn:
        log_fn(f"  [✔] Full Sync & Prune '{lib}' tersimpan ({len(live_stamps)} objek · {len(rel_rows)} relasi · {len(dbr_rows)} PF->LF).")


def _parse_source_for_dynamic_calls_rel(lines_with_seq, src_file_name):
    """
    v8.6 Enhanced Dynamic Call (*VARIABLE) Parser untuk RPG III, RPG IV Fixed/Hybrid/Free & CL/CLLE:
    - Deteksi CL otomatis lewat nama source file ATAU isi kode (_detect_is_cl_source).
    - Gabung baris lanjutan CL (+ / -) agar CALL/CHGVAR/DCL multi-baris tetap terdeteksi.
    - Tangkap CALL(E)/CALL(P)/CALLB, EXTPGM(VAR / DS.VAR / %TRIM(VAR)), EXTPROC(VAR),
      CALL PGM(*LIBL/&PGM), CALLPRC PRC(&PGM), dan SBMJOB CMD(CALL ...).
    - Tangkap pengisian variabel via EVAL/=, MOVEL/MOVE kolom fixed (termasuk tanpa spasi),
      D-spec/DCL-S INZ(...), konstanta DCL-C/fixed C (1-hop), CHGVAR positional/keyword,
      DCL positional/keyword, SQL INTO, serta PARM / DCL-PI / PGM PARM.
    """
    is_cl = ("CL" in clean_val(src_file_name)) or _detect_is_cl_source(lines_with_seq, src_id=src_file_name)
    is_fully_free = False if is_cl else _detect_implicit_col1_full_free(lines_with_seq)
    is_rpg3 = False if (is_cl or is_fully_free) else _detect_is_rpg3_source(lines_with_seq)
    cleaned_lines = []   # (seq_str, code_up, code_orig, raw_line)
    in_cl_block_comment = False

    if is_cl:
        cur_seq = ""
        cur_parts = []
        for seq_str, raw_line in lines_with_seq:
            if not raw_line or not raw_line.strip():
                continue
            work = clean_text(raw_line)
            cleaned_cl, in_cl_block_comment, _ = _strip_block_comments_inline(work, in_cl_block_comment)
            seg = cleaned_cl.strip()
            if not seg:
                continue
            if not cur_seq:
                cur_seq = seq_str
            has_cont = len(seg) >= 1 and seg[-1] in ("+", "-") and (seg.count("'") % 2 == 0)
            seg_body = seg[:-1].rstrip() if has_cont else seg
            if seg_body:
                cur_parts.append(seg_body)
            if not has_cont:
                full_orig = " ".join(cur_parts).strip()
                if full_orig:
                    cleaned_lines.append((cur_seq, full_orig.upper(), full_orig, full_orig))
                cur_seq = ""
                cur_parts = []
        if cur_parts:
            full_orig = " ".join(cur_parts).strip()
            if full_orig:
                cleaned_lines.append((cur_seq, full_orig.upper(), full_orig, full_orig))
    else:
        for seq_str, raw_line in lines_with_seq:
            if not raw_line or not raw_line.strip():
                continue
            raw_clean = clean_text(raw_line)
            upper_strip = raw_clean.strip().upper()
            if _is_free_directive_col1(raw_clean):
                is_fully_free = True
                continue
            if _is_ctdata_marker(raw_clean):
                break
            if not is_fully_free and _is_fixed_comment(raw_clean):
                continue
            code_part, _ = _split_inline_comment(raw_clean)
            code_orig = code_part.rstrip()
            if code_orig.strip():
                cleaned_lines.append((seq_str, code_orig.upper(), code_orig.strip(), code_orig))

    detected_vars = {}   # var_name -> (call_seq, call_snippet)
    re_cl_call_var = re.compile(
        r"\b(?:CALL|CALLPRC)\s+(?:(?:PGM|PRC)\s*\(\s*)?(?:(?:\*[A-Z0-9]+|&?[A-Z0-9#@$_]+)/)?(&[A-Z#@$][A-Z0-9#@$_]*)"
    )
    re_ext_dyn = re.compile(
        r"\bEXT(?:PGM|PROC)\s*\(\s*(?:%TRIM[LR]?\s*\(\s*)?([A-Z#@$][A-Z0-9#@$_.]*)\s*\)?\s*\)"
    )
    re_fixed_call = re.compile(r"\bCALLB?(?:\([A-Z\s]*\))?\s+([A-Z#@$][A-Z0-9#@$_.]*)\b")

    # Kumpulkan kamus konstanta literal RPG (DCL-C / Fixed D-spec C) untuk resolusi 1-hop (mis. W#PGM = C_PGMNAME)
    const_literals = {}
    if not is_cl:
        re_dclc = re.compile(rf"\bDCL-C\s+({IBMI_IDENT})\s+(?:CONST\s*\(\s*)?'([A-Z0-9#@$_ ]+)'")
        re_fixc = re.compile(rf"^\s*({IBMI_IDENT})\s+C\s+(?:CONST\s*\(\s*)?'([A-Z0-9#@$_ ]+)'")
        for _, code_up, _, raw_ln in cleaned_lines:
            mc = re_dclc.search(code_up)
            if mc and VALID_IBMI_OBJ_RE.match(mc.group(2).strip()):
                const_literals[mc.group(1)] = mc.group(2).strip()
            if not is_fully_free and len(raw_ln) >= 7 and raw_ln[5].upper() == "D":
                pad = raw_ln[:80].ljust(80)
                if pad[23:25].strip().upper() == "C":
                    cnm = re.sub(r"\s+", "", pad[6:21]).upper()
                    m_cv = re.search(r"'([A-Z0-9#@$_ ]+)'", pad[42:80].upper())
                    if cnm and m_cv and VALID_IBMI_OBJ_RE.match(m_cv.group(1).strip()):
                        const_literals[cnm] = m_cv.group(1).strip()
            else:
                mfc = re_fixc.match(code_up)
                if mfc and VALID_IBMI_OBJ_RE.match(mfc.group(2).strip()):
                    const_literals[mfc.group(1)] = mfc.group(2).strip()

    for ln_idx, (seq_str, code_up, code_orig, raw_ln) in enumerate(cleaned_lines):
        if is_cl:
            for m in re_cl_call_var.finditer(code_up):
                vnm = m.group(1)
                if vnm not in detected_vars:
                    detected_vars[vnm] = (ln_idx, seq_str, code_orig)
        else:
            for m in re_ext_dyn.finditer(code_up):
                vnm = m.group(1).strip()
                if vnm and not vnm.startswith("'") and vnm not in RPG_KEYWORDS_NON_VAR and vnm not in detected_vars:
                    detected_vars[vnm] = (ln_idx, seq_str, code_orig)
            if not is_fully_free and len(raw_ln) >= 6 and raw_ln[5].upper() == "C":
                cp = _parse_fixed_c_line_full(raw_ln, prefer_rpg3=is_rpg3)
                if cp["op"] in ("CALL", "CALLB") and cp["f2"]:
                    f2_tok = cp["f2"].strip()
                    if not f2_tok.startswith("'") and not f2_tok.startswith("*"):
                        base_v = f2_tok.split("(")[0].strip()
                        if base_v and base_v not in ("PGM", "PARM", "PLIST") and base_v not in detected_vars:
                            detected_vars[base_v] = (ln_idx, seq_str, code_orig)
                else:
                    no_lit_seg = re.sub(r"'[^']*'", "''", code_up[6:])
                    m = re_fixed_call.search(no_lit_seg)
                    if m:
                        vname = m.group(1)
                        if vname not in ("PGM", "PARM", "PLIST") and not vname.startswith("'") and vname not in detected_vars:
                            detected_vars[vname] = (ln_idx, seq_str, code_orig)

    if not detected_vars:
        return [("", "", "NO_VAR_CALL_IN_SOURCE", "Source terbaca tapi tidak ditemukan sintaks CALL/EXTPGM variabel")]

    results = []
    seen_res = set()
    re_cond_line = re.compile(
        r"^(?:[A-Z0-9#@$_]{0,5}\s*C\s+)?(?:IF|ELSEIF|WHEN|DOW|DOU|AND|OR|IFEQ|IFNE|IFGT|IFLT|IFGE|IFLE|WHENEQ|WHENNE|CAS|CASEQ|SELECT)\b"
    )

    for var_name, (call_idx, call_seq, call_snippet) in detected_vars.items():
        var_variants = [var_name]
        if "." in var_name:
            short_v = var_name.split(".")[-1]
            if short_v and short_v not in var_variants:
                var_variants.append(short_v)

        esc_any = "|".join(re.escape(v) for v in var_variants)
        re_assign_lit = re.compile(rf"(?<![A-Z0-9#@$_.])(?:{esc_any})\s*=\s*'([A-Z0-9#@$_ ]+)'\s*(?:;|$)")
        re_assign_any = re.compile(rf"(?<![A-Z0-9#@$_.])(?:{esc_any})\s*=\s*([^;]+)")
        re_inz_lit = re.compile(rf"(?<![A-Z0-9#@$_.])(?:{esc_any}){IBMI_B_R}.*\bINZ\s*\(\s*'([A-Z0-9#@$_ ]+)'\s*\)")
        re_move_lit = re.compile(rf"\bMOVEL?(?:\([A-Z\s]*\))?\s*'([A-Z0-9#@$_ ]+)'\s*(?:{esc_any}){IBMI_B_R}")
        re_move_fld = re.compile(rf"\bMOVEL?(?:\([A-Z\s]*\))?\s+([A-Z#@$][A-Z0-9#@$_]*)\s+(?:{esc_any}){IBMI_B_R}")
        re_cl_chg_lit = re.compile(
            rf"\b(?:CHGVAR\s+(?:VAR\s*\(\s*(?:{esc_any})\s*\)\s+VALUE\s*\(\s*'([A-Z0-9#@$_ ]+)'\s*\)|(?<![A-Z0-9#@$_])(?:{esc_any})(?![A-Z0-9#@$_])\s+(?:VALUE\s*\(\s*'([A-Z0-9#@$_ ]+)'\s*\)|'([A-Z0-9#@$_ ]+)'\s*$))|DCL\s+(?:VAR\s*\(\s*(?:{esc_any})\s*\)|(?<![A-Z0-9#@$_])(?:{esc_any})(?![A-Z0-9#@$_])).*\bVALUE\s*\(\s*'([A-Z0-9#@$_ ]+)'\s*\))"
        )
        re_cl_chg_any = re.compile(
            rf"\bCHGVAR\s+(?:VAR\s*\(\s*(?:{esc_any})\s*\)\s+VALUE\s*\((.+)\)|(?<![A-Z0-9#@$_])(?:{esc_any})(?![A-Z0-9#@$_])\s+(?:VALUE\s*\((.+)\)|(.+)))$"
        )
        re_cl_pgm_parm = re.compile(rf"\bPGM\b.*\bPARM\s*\([^)]*(?:{esc_any})(?![A-Z0-9#@$_])")
        re_sql_into = re.compile(rf"\bINTO\b.*:(?:{esc_any}){IBMI_B_R}")
        re_parm = re.compile(rf"\bPARM\b.*(?<![A-Z0-9#@$_.])(?:{esc_any}){IBMI_B_R}")

        found_for_var = False
        in_var_dspec = False
        in_dcl_pi = False

        for ln_idx, (seq_str, code_up, code_orig, raw_ln) in enumerate(cleaned_lines):
            if ln_idx == call_idx:
                continue

            if not is_cl:
                if re.search(r"\bDCL-PI\b", code_up) or (not is_fully_free and len(raw_ln) >= 25 and raw_ln[5].upper() == "D" and raw_ln[23:25].strip().upper() == "PI"):
                    in_dcl_pi = True
                elif re.search(r"\bEND-PI\b", code_up) or (not is_fully_free and len(raw_ln) >= 25 and raw_ln[5].upper() == "D" and raw_ln[23:25].strip().upper() in ("S", "DS", "C", "PR")) or (not is_fully_free and len(raw_ln) >= 6 and raw_ln[5].upper() in ("C", "O", "F", "H", "P")):
                    in_dcl_pi = False

                # Lacak D-spec multi-baris agar INZ('...') di baris lanjutan tetap tertangkap
                if not is_fully_free and len(raw_ln) >= 7 and raw_ln[5].upper() == "D":
                    pad = raw_ln[:80].ljust(80)
                    d_nm = re.sub(r"\s+", "", pad[6:21]).upper()
                    d_kw = pad[42:80].upper()
                    if d_nm:
                        in_var_dspec = (d_nm in var_variants)
                    if in_var_dspec:
                        m_inz_cont = re.search(r"\bINZ\s*\(\s*'([A-Z0-9#@$_ ]+)'\s*\)", d_kw)
                        if m_inz_cont:
                            lv = m_inz_cont.group(1).strip()
                            if VALID_IBMI_OBJ_RE.match(lv):
                                key = (var_name, lv, "RESOLVED_LITERAL")
                                if key not in seen_res:
                                    seen_res.add(key)
                                    results.append((var_name, lv, "RESOLVED_LITERAL", f"Seq {seq_str}: {code_orig[:95]}"))
                                    found_for_var = True
                                continue
                    if in_dcl_pi and d_nm in var_variants and not found_for_var:
                        key = (var_name, "", "FROM_ENTRY_PARM")
                        if key not in seen_res:
                            seen_res.add(key)
                            results.append((var_name, "", "FROM_ENTRY_PARM", f"Seq {seq_str}: {code_orig[:95]}"))
                            found_for_var = True
                        continue
                else:
                    in_var_dspec = False

                # Cek Fixed C-spec MOVE/MOVEL berdasarkan posisi kolom asli (menangani literal tanpa spasi)
                if not is_fully_free and len(raw_ln) >= 6 and raw_ln[5].upper() == "C":
                    cp = _parse_fixed_c_line_full(raw_ln, prefer_rpg3=is_rpg3)
                    if cp["op"] in ("MOVE", "MOVEL") and cp["res"] in var_variants:
                        f2_s = cp["f2"].strip()
                        if f2_s.startswith("'") and f2_s.endswith("'"):
                            lv = f2_s[1:-1].strip()
                            if VALID_IBMI_OBJ_RE.match(lv):
                                key = (var_name, lv, "RESOLVED_LITERAL")
                                if key not in seen_res:
                                    seen_res.add(key)
                                    results.append((var_name, lv, "RESOLVED_LITERAL", f"Seq {seq_str}: {code_orig[:95]}"))
                                    found_for_var = True
                                continue
                        elif f2_s in const_literals:
                            lv = const_literals[f2_s]
                            key = (var_name, lv, "RESOLVED_LITERAL")
                            if key not in seen_res:
                                seen_res.add(key)
                                results.append((var_name, lv, "RESOLVED_LITERAL", f"Seq {seq_str}: {code_orig[:95]} (Const {f2_s})"))
                                found_for_var = True
                            continue
                        elif f2_s and not f2_s.startswith("*"):
                            key = (var_name, "", "FROM_DB_OR_FIELD")
                            if key not in seen_res:
                                seen_res.add(key)
                                results.append((var_name, "", "FROM_DB_OR_FIELD", f"Seq {seq_str}: {code_orig[:95]}"))
                                found_for_var = True
                            continue

            is_cond_stmt = bool(re_cond_line.match(code_up.strip()))
            lit_val = None
            if is_cl:
                m = re_cl_chg_lit.search(code_up)
                if m:
                    lit_val = (m.group(1) or m.group(2) or m.group(3) or m.group(4) or "").strip()
            else:
                for rx in ((re_inz_lit, re_move_lit) if is_cond_stmt else (re_assign_lit, re_inz_lit, re_move_lit)):
                    m = rx.search(code_up)
                    if m:
                        lit_val = m.group(1).strip()
                        break

            if lit_val and VALID_IBMI_OBJ_RE.match(lit_val):
                key = (var_name, lit_val, "RESOLVED_LITERAL")
                if key not in seen_res:
                    seen_res.add(key)
                    results.append((var_name, lit_val, "RESOLVED_LITERAL", f"Seq {seq_str}: {code_orig[:95]}"))
                    found_for_var = True
                continue

            if re_sql_into.search(code_up):
                key = (var_name, "", "FROM_DB_OR_FIELD")
                if key not in seen_res:
                    seen_res.add(key)
                    results.append((var_name, "", "FROM_DB_OR_FIELD", f"Seq {seq_str}: {code_orig[:95]}"))
                    found_for_var = True
                continue

            if is_cl:
                if re_cl_pgm_parm.search(code_up):
                    key = (var_name, "", "FROM_ENTRY_PARM")
                    if key not in seen_res:
                        seen_res.add(key)
                        results.append((var_name, "", "FROM_ENTRY_PARM", f"Seq {seq_str}: {code_orig[:95]}"))
                        found_for_var = True
                    continue
                m_any = re_cl_chg_any.search(code_up)
                if m_any:
                    rhs = (m_any.group(1) or m_any.group(2) or m_any.group(3) or "").strip()
                    if rhs and not rhs.startswith(("' '", "''", "*BLANKS")):
                        rt = "DYNAMIC_PATTERN" if any(k in rhs for k in ("*CAT", "*TCAT", "*BCAT", "||", "|>", "|<")) else "FROM_DB_OR_FIELD"
                        key = (var_name, "", rt)
                        if key not in seen_res:
                            seen_res.add(key)
                            results.append((var_name, "", rt, f"Seq {seq_str}: {code_orig[:95]}"))
                            found_for_var = True
            else:
                m_any = None if is_cond_stmt else re_assign_any.search(code_up)
                if m_any:
                    rhs = m_any.group(1).strip()
                    rhs_clean = rhs.strip("()")
                    if rhs_clean in const_literals:
                        lv = const_literals[rhs_clean]
                        key = (var_name, lv, "RESOLVED_LITERAL")
                        if key not in seen_res:
                            seen_res.add(key)
                            results.append((var_name, lv, "RESOLVED_LITERAL", f"Seq {seq_str}: {code_orig[:95]} (Const {rhs_clean})"))
                            found_for_var = True
                        continue
                    if rhs and not rhs.startswith("*BLANK") and rhs != "''":
                        rt = "DYNAMIC_PATTERN" if any(k in rhs for k in ("+", "%TRIM", "%SUBST")) else "FROM_DB_OR_FIELD"
                        key = (var_name, "", rt)
                        if key not in seen_res:
                            seen_res.add(key)
                            results.append((var_name, "", rt, f"Seq {seq_str}: {code_orig[:95]}"))
                            found_for_var = True
                elif re_move_fld.search(code_up):
                    mf = re_move_fld.search(code_up)
                    src_f = mf.group(1) if mf else ""
                    if src_f in const_literals:
                        lv = const_literals[src_f]
                        key = (var_name, lv, "RESOLVED_LITERAL")
                        if key not in seen_res:
                            seen_res.add(key)
                            results.append((var_name, lv, "RESOLVED_LITERAL", f"Seq {seq_str}: {code_orig[:95]} (Const {src_f})"))
                            found_for_var = True
                    else:
                        key = (var_name, "", "FROM_DB_OR_FIELD")
                        if key not in seen_res:
                            seen_res.add(key)
                            results.append((var_name, "", "FROM_DB_OR_FIELD", f"Seq {seq_str}: {code_orig[:95]}"))
                            found_for_var = True

            if not found_for_var and (re_parm.search(code_up) or (in_dcl_pi and any(re.match(rf"^{re.escape(v)}{IBMI_B_R}", code_up.strip()) for v in var_variants))):
                key = (var_name, "", "FROM_ENTRY_PARM")
                if key not in seen_res:
                    seen_res.add(key)
                    results.append((var_name, "", "FROM_ENTRY_PARM", f"Seq {seq_str}: {code_orig[:95]}"))
                    found_for_var = True

        if not found_for_var:
            results.append((var_name, "", "UNRESOLVED_DYNAMIC", f"Call di Seq {call_seq}: {call_snippet[:90]}"))

    return results


def trace_variable_calls_for_program(conn, pgm_lib, pgm_name, scope_libs, log_fn=None, job_libl=None, ram_cache=None):
    """
    v8.6/v9.0 Enhanced 4-Layer Source Tracer untuk *VARIABLE:
    - Otomatis resolve pgm_lib jika masih '*LIBL' / kosong agar key SQLite cocok dengan target_home_lib.
    - Layer 0: Cek RAM Cache sesi (0 query ke AS/400 bila program baru dibuka di Flow Reader).
    - Layer 1: QSYS2.BOUND_MODULE_INFO (support *LIBL / IN scope_libs).
    - Layer 2: DSPOBJD DETAIL(*SERVICE) prioritas OBJTYPE(*PGM) lalu *SRVPGM / *ALL.
    - Layer 3A: QSYS2.SYSPARTITIONSTAT pada scope_libs + job_libl.
    - Layer 3B: Fallback lintas library non-sistem (menangkap kasus library objek != library source).
    """
    if conn is None:
        return
    cursor = conn.cursor()
    try:
        pgm_lib = clean_val(pgm_lib)
        pgm_name = sanitize_sysname(pgm_name) or clean_val(pgm_name)
        valid_scope = [sanitize_sysname(lb) for lb in (scope_libs or []) if sanitize_sysname(lb)]
        valid_job = [sanitize_sysname(lb) for lb in (job_libl or []) if sanitize_sysname(lb)]

        # Resolve pgm_lib konkret bila dikirim '*LIBL' atau kosong
        if not pgm_lib or pgm_lib in DYNAMIC_LIBS or pgm_lib.startswith("*"):
            with _REL_INDEX_LOCK:
                homes = OBJ_HOME_LIBS.get(pgm_name, [])
                resolved_lb = next((lb for lb in valid_scope if lb in homes), "") or (homes[0] if homes else "")
            if not resolved_lb:
                st_obj = quick_lookup_object_statistics(conn, pgm_name, valid_scope, obj_type="*PGM", job_libl=valid_job)
                if st_obj.get("lib") and st_obj["lib"] not in DYNAMIC_LIBS:
                    resolved_lb = st_obj["lib"]
            pgm_lib = resolved_lb or (valid_scope[0] if valid_scope else "*LIBL")

        search_libs = list(dict.fromkeys(
            ([pgm_lib] if is_valid_ibmi_sysname(pgm_lib) else []) + valid_scope + valid_job
        ))

        candidates = []
        seen_cand = set()
        debug_notes = []
        rows_to_save = []
        source_read_success = False

        def add_cand(method, sl, sf, sm):
            sl, sf, sm = sanitize_sysname(sl), sanitize_sysname(sf), sanitize_sysname(sm)
            if sl and sf and sm and (sl, sf, sm) not in seen_cand:
                seen_cand.add((sl, sf, sm))
                candidates.append((method, sl, sf, sm))

        # --- Layer 0: Instant RAM Cache (jika source program sudah ada di memori sesi) ---
        if ram_cache:
            try:
                exact_lib_known = is_valid_ibmi_sysname(pgm_lib)
                for k, val in list(ram_cache.items()):
                    if (
                        isinstance(k, tuple) and len(k) == 4 and k[0] == "SRC"
                        and clean_val(k[3]) == pgm_name
                        and (not exact_lib_known or clean_val(k[1]) == pgm_lib)
                        and val
                    ):
                        sl0, sf0, sm0 = clean_val(k[1]), clean_val(k[2]), clean_val(k[3])
                        loc_str = f"{sl0}/{sf0}({sm0})"
                        parsed = _parse_source_for_dynamic_calls_rel(val, sf0)
                        for var_nm, res_obj, res_typ, ev_line in parsed:
                            rows_to_save.append([pgm_lib, pgm_name, loc_str, "LAYER0_RAM_CACHE", var_nm, res_obj, res_typ, ev_line])
                        source_read_success = True
                        break
            except Exception:
                pass

        # --- Layer 1: QSYS2.BOUND_MODULE_INFO ---
        if not source_read_success:
            try:
                if is_valid_ibmi_sysname(pgm_lib):
                    cursor.execute(
                        "SELECT BOUND_MODULE, SOURCE_FILE_LIBRARY, SOURCE_FILE, SOURCE_FILE_MEMBER "
                        f"FROM QSYS2.BOUND_MODULE_INFO WHERE PROGRAM_LIBRARY = '{pgm_lib}' AND PROGRAM_NAME = '{pgm_name}'"
                    )
                elif search_libs:
                    in_l1 = ", ".join(f"'{lb}'" for lb in search_libs)
                    cursor.execute(
                        "SELECT BOUND_MODULE, SOURCE_FILE_LIBRARY, SOURCE_FILE, SOURCE_FILE_MEMBER "
                        f"FROM QSYS2.BOUND_MODULE_INFO WHERE PROGRAM_LIBRARY IN ({in_l1}) AND PROGRAM_NAME = '{pgm_name}'"
                    )
                else:
                    cursor.execute(
                        "SELECT BOUND_MODULE, SOURCE_FILE_LIBRARY, SOURCE_FILE, SOURCE_FILE_MEMBER "
                        f"FROM QSYS2.BOUND_MODULE_INFO WHERE PROGRAM_NAME = '{pgm_name}' FETCH FIRST 5 ROWS ONLY"
                    )
                for r in cursor.fetchall():
                    add_cand("LAYER1_BOUND_MODULE_INFO", r[1], r[2], r[3])
            except Exception as e:
                _check_conn_error(e)
                debug_notes.append(f"L1 err: {e}")

        # --- Layer 2: DSPOBJD DETAIL(*SERVICE) prioritas *PGM / *SRVPGM ---
        if not source_read_success and not candidates:
            out_srv = "OBJSRV"
            l2_libs = [pgm_lib] if is_valid_ibmi_sysname(pgm_lib) else (search_libs[:4] or ["*LIBL"])
            for lb2 in l2_libs:
                for otyp2 in ("*PGM", "*SRVPGM", "*ALL"):
                    try:
                        drop_qtemp_object_silent(cursor, f"QTEMP/{out_srv}")
                        safe_qcmdexc(
                            cursor,
                            f"DSPOBJD OBJ({lb2}/{pgm_name}) OBJTYPE({otyp2}) DETAIL(*SERVICE) OUTPUT(*OUTFILE) OUTFILE(QTEMP/{out_srv})"
                        )
                        cursor.execute(f"SELECT ODOBTP, ODSRCL, ODSRCF, ODSRCM FROM QTEMP.{out_srv}")
                        for r in cursor.fetchall():
                            add_cand("LAYER2_DSPOBJD_SERVICE", r[1], r[2], r[3])
                    except Exception as e:
                        _check_conn_error(e)
                        debug_notes.append(f"L2({lb2}/{otyp2}) err: {e}")
                    finally:
                        drop_qtemp_object_silent(cursor, f"QTEMP/{out_srv}")
                    if candidates:
                        break
                if candidates:
                    break

        def try_candidates(cand_list, stop_on_first=False):
            nonlocal source_read_success
            for method, sl, sf, sm in cand_list:
                loc_str = f"{sl}/{sf}({sm})"
                try:
                    tmp_cache = ram_cache if isinstance(ram_cache, dict) else {}
                    lines_with_seq, _ = fetch_source_to_ram(conn, sl, sf, sm, tmp_cache)
                    if lines_with_seq:
                        source_read_success = True
                        for var_nm, res_obj, res_typ, ev_line in _parse_source_for_dynamic_calls_rel(lines_with_seq, sf):
                            rows_to_save.append([pgm_lib, pgm_name, loc_str, method, var_nm, res_obj, res_typ, ev_line])
                        if stop_on_first:
                            break
                except Exception as e:
                    _check_conn_error(e)
                    debug_notes.append(f"{loc_str} err: {e}")

        if not source_read_success and candidates:
            try_candidates(candidates, stop_on_first=False)

        # --- Layer 3A: QSYS2.SYSPARTITIONSTAT di scope_libs + job_libl ---
        if not source_read_success:
            in_clause = ", ".join(f"'{lb}'" for lb in search_libs if lb)
            if in_clause:
                l3_cands = []
                try:
                    cursor.execute(
                        "SELECT SYSTEM_TABLE_SCHEMA, SYSTEM_TABLE_NAME, SYSTEM_TABLE_MEMBER "
                        f"FROM QSYS2.SYSPARTITIONSTAT WHERE SYSTEM_TABLE_MEMBER = '{pgm_name}' "
                        f"AND SOURCE_TYPE IS NOT NULL AND SYSTEM_TABLE_SCHEMA IN ({in_clause})"
                    )
                    for r in cursor.fetchall():
                        sl, sf, sm = sanitize_sysname(r[0]), sanitize_sysname(r[1]), sanitize_sysname(r[2])
                        if sl and sf and sm and (sl, sf, sm) not in seen_cand:
                            seen_cand.add((sl, sf, sm))
                            l3_cands.append(("LAYER3_SYSPARTITIONSTAT", sl, sf, sm))
                except Exception as e:
                    _check_conn_error(e)
                    debug_notes.append(f"L3A err: {e}")
                if l3_cands:
                    try_candidates(l3_cands, stop_on_first=True)

        # --- Layer 3B: Fallback lintas library non-sistem (bila library source terpisah dari library objek!) ---
        if not source_read_success:
            l3b_cands = []
            try:
                cursor.execute(
                    "SELECT SYSTEM_TABLE_SCHEMA, SYSTEM_TABLE_NAME, SYSTEM_TABLE_MEMBER "
                    f"FROM QSYS2.SYSPARTITIONSTAT WHERE SYSTEM_TABLE_MEMBER = '{pgm_name}' "
                    f"AND SOURCE_TYPE IS NOT NULL AND SYSTEM_TABLE_SCHEMA NOT IN ({SYSTEM_SCHEMAS_EXCLUDE}) "
                    "FETCH FIRST 5 ROWS ONLY"
                )
                for r in cursor.fetchall():
                    sl, sf, sm = sanitize_sysname(r[0]), sanitize_sysname(r[1]), sanitize_sysname(r[2])
                    if sl and sf and sm and (sl, sf, sm) not in seen_cand:
                        seen_cand.add((sl, sf, sm))
                        l3b_cands.append(("LAYER3B_CROSSLIB_SRC", sl, sf, sm))
            except Exception as e:
                _check_conn_error(e)
                debug_notes.append(f"L3B err: {e}")
            if l3b_cands:
                try_candidates(l3b_cands, stop_on_first=True)

        if not rows_to_save:
            tried_locs = ", ".join(f"{sl}/{sf}({sm})" for _, sl, sf, sm in candidates) or "Tidak ada stamp source"
            note_str = " | ".join(debug_notes)[:180] if debug_notes else "Member source tidak ditemukan"
            rows_to_save.append([pgm_lib, pgm_name, tried_locs, "ALL_3_LAYERS_CHECKED", "*VARIABLE", "", "SOURCE_NOT_FOUND", note_str])

        clear_var_from_sqlite(pgm_pairs=[(pgm_lib, pgm_name)], append_rows=rows_to_save)
    finally:
        _close_cursor_silent(cursor)


def _resolve_target_pairs_rel(raw_targets, library_list, scope_set):
    resolved = []
    seen = set()
    with _REL_INDEX_LOCK:
        for token in raw_targets:
            token = clean_val(token)
            if not token:
                continue
            if "/" in token:
                req_lib, req_obj = [p.strip() for p in token.split("/", 1)]
                if req_lib and req_obj and (req_lib, req_obj) not in seen:
                    seen.add((req_lib, req_obj))
                    resolved.append((req_lib, req_obj))
                continue

            home_libs = OBJ_HOME_LIBS.get(token, [])
            matched_in_scope = [lb for lb in library_list if lb in home_libs]
            if matched_in_scope:
                for lb in matched_in_scope:
                    if (lb, token) not in seen:
                        seen.add((lb, token))
                        resolved.append((lb, token))
            else:
                ext_libs = []
                for r in caller_index.get(token, []):
                    if clean_val(r.get("source_lib", "")) in scope_set:
                        tl = clean_val(r.get("target_lib", "")) or "*LIBL"
                        if tl not in ext_libs:
                            ext_libs.append(tl)
                if ext_libs:
                    concrete = [lb for lb in ext_libs if lb not in DYNAMIC_LIBS]
                    for lb in (concrete if concrete else ["*LIBL"]):
                        if (lb, token) not in seen:
                            seen.add((lb, token))
                            resolved.append((lb, token))
                else:
                    pair = (library_list[0] if library_list else "*LIBL", token)
                    if pair not in seen:
                        seen.add(pair)
                        resolved.append(pair)
    return resolved


def _dedupe_callees_rel(raw_callees):
    has_explicit_lib = {
        (s_lib, t_obj, o_type)
        for s_lib, t_lib, t_obj, _, o_type, _ in raw_callees
        if t_lib not in DYNAMIC_LIBS
    }
    merged = {}
    order = []
    for item in raw_callees:
        s_lib, t_lib, t_obj, t_desc, o_type, f_use = item
        if o_type != "*FILE" and t_lib in DYNAMIC_LIBS and (s_lib, t_obj, o_type) in has_explicit_lib:
            continue
        if o_type == "*FILE":
            key = (s_lib, t_lib, t_obj, o_type, f_use)
            if key not in merged:
                merged[key] = item
                order.append(key)
        else:
            key = (s_lib, t_lib, t_obj, o_type)
            if key not in merged:
                merged[key] = item
                order.append(key)
            else:
                prev = merged[key]
                if prev[5] == "Call / Bound" and f_use != "Call / Bound":
                    merged[key] = (s_lib, t_lib, t_obj, t_desc or prev[3], o_type, f_use)
                elif not prev[3] and t_desc:
                    merged[key] = (prev[0], prev[1], prev[2], t_desc, prev[4], prev[5])
    return [merged[k] for k in order]


def _lookup_file_keys_ram(conn, lib_nm, file_nm, col_meta_override=None):
    """Tarik key fields & Select/Omit LF/PF (read-only: DSPFD *ACCPTH, *SELECT & SYSCOLUMNS, cached di RAM)."""
    lb = sanitize_sysname(lib_nm)
    fn = sanitize_sysname(file_nm)
    if not fn:
        return {"unique": False, "keys": [], "select_omit": []}
    ck = (lb, fn)
    with _REL_INDEX_LOCK:
        cached = LF_KEYS_CACHE.get(ck)
    if cached is not None:
        return cached
    if conn is None or not lb or lb.startswith("*"):
        return {"unique": False, "keys": [], "select_omit": []}

    cursor = conn.cursor()
    col_meta = dict(col_meta_override) if isinstance(col_meta_override, dict) else {}
    keys_out = []
    sel_omit_out = []
    is_unique = False
    try:
        if col_meta_override is None:
            try:
                cursor.execute(
                    "SELECT SYSTEM_COLUMN_NAME, DATA_TYPE, LENGTH, NUMERIC_SCALE, COALESCE(COLUMN_TEXT, '') "
                    "FROM QSYS2.SYSCOLUMNS "
                    f"WHERE SYSTEM_TABLE_SCHEMA = '{lb}' AND SYSTEM_TABLE_NAME = '{fn}'"
                )
                for cr in cursor.fetchall():
                    cn = clean_val(cr[0])
                    if cn:
                        dt = str(cr[1] or "").strip().upper()
                        ln = str(cr[2] or "").strip()
                        sc = cr[3]
                        len_s = f"{ln},{sc}" if (sc is not None and str(sc).strip() not in ("", "0")) else ln
                        col_meta[cn] = {"dtype": dt, "len": len_s, "text": clean_text(cr[4] or "")}
            except Exception as e_col:
                _check_conn_error(e_col)

        try:
            drop_qtemp_object_silent(cursor, "QTEMP/TMPACCP")
            safe_qcmdexc(
                cursor,
                f"DSPFD FILE({lb}/{fn}) TYPE(*ACCPTH) OUTPUT(*OUTFILE) OUTFILE(QTEMP/TMPACCP)"
            )
            cursor.execute("SELECT * FROM QTEMP.TMPACCP")
            cols = [c[0].upper() for c in (cursor.description or [])]
            rows = cursor.fetchall()
            if rows and "APKEYF" in cols:
                i_kf = cols.index("APKEYF")
                i_kn = cols.index("APKEYN") if "APKEYN" in cols else -1
                i_ks = cols.index("APKSEQ") if "APKSEQ" in cols else -1
                i_uq = cols.index("APUNIQ") if "APUNIQ" in cols else -1
                seen_k = set()
                tmp_k = []
                for idx_r, r in enumerate(rows):
                    kf = clean_val(r[i_kf]) if len(r) > i_kf else ""
                    if not kf or kf.startswith("*"):
                        continue
                    try:
                        kseq = int(r[i_kn]) if (i_kn >= 0 and r[i_kn] is not None) else (idx_r + 1)
                    except Exception:
                        kseq = idx_r + 1
                    kord_raw = clean_val(r[i_ks]) if (i_ks >= 0 and len(r) > i_ks) else "A"
                    kord = "DESC" if kord_raw.startswith("D") else "ASC"
                    if i_uq >= 0 and len(r) > i_uq and clean_val(r[i_uq]) in ("U", "Y", "1"):
                        is_unique = True
                    if (kseq, kf) not in seen_k:
                        seen_k.add((kseq, kf))
                        cm = col_meta.get(kf, {})
                        tmp_k.append({
                            "seq": kseq,
                            "field": kf,
                            "order": kord,
                            "dtype": cm.get("dtype", ""),
                            "len": cm.get("len", ""),
                            "text": cm.get("text", ""),
                        })
                tmp_k.sort(key=lambda x: x["seq"])
                keys_out = tmp_k
        except Exception as e_fd:
            _check_conn_error(e_fd)
        finally:
            drop_qtemp_object_silent(cursor, "QTEMP/TMPACCP")

        # Tarik Select / Omit Rules (DSPFD TYPE(*SELECT))
        try:
            drop_qtemp_object_silent(cursor, "QTEMP/TMPSEL")
            safe_qcmdexc(
                cursor,
                f"DSPFD FILE({lb}/{fn}) TYPE(*SELECT) OUTPUT(*OUTFILE) OUTFILE(QTEMP/TMPSEL)"
            )
            cursor.execute("SELECT * FROM QTEMP.TMPSEL")
            scols = [c[0].upper() for c in (cursor.description or [])]
            srows = cursor.fetchall()
            if srows and "SORULE" in scols:
                i_rule = scols.index("SORULE")
                i_fld = scols.index("SOFLD") if "SOFLD" in scols else -1
                i_cmp = scols.index("SOCOMP") if "SOCOMP" in scols else -1
                i_val = scols.index("SOVAL") if "SOVAL" in scols else -1
                for sr in srows:
                    rl_raw = clean_val(sr[i_rule]) if len(sr) > i_rule else ""
                    if not rl_raw:
                        continue
                    rl = "OMIT" if rl_raw.startswith("O") else ("SELECT" if rl_raw.startswith("S") else rl_raw)
                    fld = clean_val(sr[i_fld]) if (i_fld >= 0 and len(sr) > i_fld) else ""
                    cmp_s = clean_val(sr[i_cmp]) if (i_cmp >= 0 and len(sr) > i_cmp) else ""
                    val_s = clean_text(sr[i_val]).strip() if (i_val >= 0 and len(sr) > i_val and sr[i_val] is not None) else ""
                    if not fld and not cmp_s and val_s in ("", "*ALL", "ALL"):
                        sel_omit_out.append({"rule": rl, "field": "", "comp": "AL", "value": ""})
                    else:
                        sel_omit_out.append({"rule": rl, "field": fld, "comp": cmp_s, "value": val_s})
        except Exception as e_sel:
            _check_conn_error(e_sel)
        finally:
            drop_qtemp_object_silent(cursor, "QTEMP/TMPSEL")

        if not keys_out:
            try:
                cursor.execute(
                    "SELECT k.COLUMN_NAME, k.ORDINAL_POSITION, k.ORDERING, i.IS_UNIQUE "
                    "FROM QSYS2.SYSKEYS k "
                    "JOIN QSYS2.SYSINDEXES i ON i.SYSTEM_INDEX_SCHEMA = k.SYSTEM_INDEX_SCHEMA AND i.SYSTEM_INDEX_NAME = k.SYSTEM_INDEX_NAME "
                    f"WHERE k.SYSTEM_INDEX_SCHEMA = '{lb}' AND k.SYSTEM_INDEX_NAME = '{fn}' "
                    "ORDER BY k.ORDINAL_POSITION"
                )
                for r in cursor.fetchall():
                    kf = clean_val(r[0])
                    if not kf:
                        continue
                    kseq = int(r[1] or (len(keys_out) + 1))
                    kord = "DESC" if str(r[2] or "A").upper().startswith("D") else "ASC"
                    if str(r[3] or "").upper() in ("U", "Y", "YES", "E"):
                        is_unique = True
                    cm = col_meta.get(kf, {})
                    keys_out.append({
                        "seq": kseq,
                        "field": kf,
                        "order": kord,
                        "dtype": cm.get("dtype", ""),
                        "len": cm.get("len", ""),
                        "text": cm.get("text", ""),
                    })
            except Exception as e_sk:
                _check_conn_error(e_sk)
    finally:
        _close_cursor_silent(cursor)

    res_obj = {"unique": is_unique, "keys": keys_out, "select_omit": sel_omit_out}
    with _REL_INDEX_LOCK:
        LF_KEYS_CACHE[ck] = res_obj
    return res_obj


def _batch_lookup_lf_keys_ram(conn, lf_pairs):
    """Tarik batch Key Fields & Select/Omit untuk daftar (lf_lib, lf_name) dgn 1 query SYSCOLUMNS per schema."""
    out = {}
    uncached = []
    seen = set()
    for lb_raw, fn_raw in (lf_pairs or [])[:80]:
        lb = sanitize_sysname(lb_raw)
        fn = sanitize_sysname(fn_raw)
        if not fn or (lb, fn) in seen:
            continue
        seen.add((lb, fn))
        with _REL_INDEX_LOCK:
            cached = LF_KEYS_CACHE.get((lb, fn))
        if cached is not None:
            out[f"{lb}/{fn}"] = cached
        elif conn is not None and lb and not lb.startswith("*"):
            uncached.append((lb, fn))
        else:
            out[f"{lb}/{fn}"] = {"unique": False, "keys": [], "select_omit": []}

    if not uncached or conn is None:
        return out

    by_schema = defaultdict(list)
    for lb, fn in uncached:
        by_schema[lb].append(fn)

    batch_col_meta = defaultdict(dict)  # (lb, fn) -> {col: meta}
    cursor = conn.cursor()
    try:
        for lb, fns in by_schema.items():
            in_fns = ", ".join(f"'{f}'" for f in fns)
            try:
                cursor.execute(
                    "SELECT SYSTEM_TABLE_NAME, SYSTEM_COLUMN_NAME, DATA_TYPE, LENGTH, NUMERIC_SCALE, COALESCE(COLUMN_TEXT, '') "
                    "FROM QSYS2.SYSCOLUMNS "
                    f"WHERE SYSTEM_TABLE_SCHEMA = '{lb}' AND SYSTEM_TABLE_NAME IN ({in_fns})"
                )
                for cr in cursor.fetchall():
                    tnm = sanitize_sysname(cr[0])
                    cn = clean_val(cr[1])
                    if tnm and cn:
                        dt = str(cr[2] or "").strip().upper()
                        ln = str(cr[3] or "").strip()
                        sc = cr[4]
                        len_s = f"{ln},{sc}" if (sc is not None and str(sc).strip() not in ("", "0")) else ln
                        batch_col_meta[(lb, tnm)][cn] = {"dtype": dt, "len": len_s, "text": clean_text(cr[5] or "")}
            except Exception as e_bc:
                _check_conn_error(e_bc)
    finally:
        _close_cursor_silent(cursor)

    for lb, fn in uncached:
        out[f"{lb}/{fn}"] = _lookup_file_keys_ram(conn, lb, fn, col_meta_override=batch_col_meta.get((lb, fn), {}))
    return out


def _collect_pf_lf_details_rel(conn, res, scope_libs, fetch_keys=False):
    """Bangun daftar LF beserta detail key fields & Select/Omit (instan dari cache, lazy-load saat fetch_keys=True)."""
    lf_items = []
    seen_lf = set()
    pf_roots = []  # (pf_lib, pf_name, highlight_lf_name)

    with _REL_INDEX_LOCK:
        for d in (res.get("data") or []):
            tlb = clean_val(d.get("target_lib") or d.get("home_lib") or "")
            tnm = clean_val(d.get("target_name") or d.get("target") or "")
            if not tnm:
                continue
            has_child_lfs = bool(d.get("lf_pairs") or DBR_CACHE.get((tlb, tnm)))
            rev_pfs = []
            for (pfl, pfn), chs in DBR_CACHE.items():
                if any((clb == tlb or not tlb or tlb.startswith("*")) and cnm == tnm for clb, cnm in chs):
                    rev_pfs.append((pfl, pfn, tnm))
            if has_child_lfs:
                pf_roots.append((tlb, tnm, ""))
            if rev_pfs:
                pf_roots.extend(rev_pfs)
            elif not has_child_lfs:
                is_file_obj = bool(DESC_CACHE_TYPED.get((tlb, tnm, "*FILE")))
                if is_file_obj or any((tlb, tnm) == k for k in DBR_CACHE.keys()):
                    pf_roots.append((tlb, tnm, tnm))

        for pf_lb, pf_nm, hl_lf in pf_roots:
            lfs = list(DBR_CACHE.get((pf_lb, pf_nm), []))
            if not lfs and hl_lf == pf_nm:
                lfs = [(pf_lb, pf_nm)]
            for lf_lb, lf_nm in lfs:
                if (pf_lb, pf_nm, lf_lb, lf_nm) in seen_lf:
                    continue
                seen_lf.add((pf_lb, pf_nm, lf_lb, lf_nm))
                desc = DESC_CACHE.get((lf_lb, lf_nm), "") or DESC_CACHE_TYPED.get((lf_lb, lf_nm, "*FILE"), "")
                cached_k = LF_KEYS_CACHE.get((lf_lb, lf_nm))
                lf_items.append({
                    "pf_lib": pf_lb,
                    "pf_name": pf_nm,
                    "lf_lib": lf_lb,
                    "lf_name": lf_nm,
                    "desc": desc,
                    "is_target": (lf_nm == hl_lf) or any(
                        clean_val(d.get("target_name") or d.get("target") or "") == lf_nm for d in (res.get("data") or [])
                    ),
                    "keys_loaded": cached_k is not None,
                    "unique": bool(cached_k.get("unique")) if cached_k else False,
                    "keys": list(cached_k.get("keys") or []) if cached_k else [],
                    "select_omit": list(cached_k.get("select_omit") or []) if cached_k else [],
                })

    lf_items.sort(key=lambda x: (0 if x["is_target"] else 1, x["pf_name"], x["lf_name"]))

    if fetch_keys and conn is not None and lf_items:
        missing_pairs = [(it["lf_lib"], it["lf_name"]) for it in lf_items[:80] if not it["keys_loaded"]]
        if missing_pairs:
            kmap = _batch_lookup_lf_keys_ram(conn, missing_pairs)
            for it in lf_items:
                kinfo = kmap.get(f"{it['lf_lib']}/{it['lf_name']}")
                if kinfo is not None:
                    it["keys_loaded"] = True
                    it["unique"] = bool(kinfo.get("unique"))
                    it["keys"] = list(kinfo.get("keys") or [])
                    it["select_omit"] = list(kinfo.get("select_omit") or [])
    return lf_items


def analyze_full_impact_local(library_list, raw_targets, direction="both"):
    """Analisis relasi objek O(1) 100% lokal dari cache memori bersama server."""
    t_start = time.perf_counter()
    scope_set = set(library_list)
    target_pairs = _resolve_target_pairs_rel(raw_targets, library_list, scope_set)
    need_down = direction in ("both", "downstream")
    need_up = direction in ("both", "upstream")

    results_data = []
    table_rows = []
    var_debug_rows = []

    with _REL_INDEX_LOCK:
        for (target_home_lib, target_name) in target_pairs:
            lf_pairs = DBR_CACHE.get((target_home_lib, target_name), []) if need_down else []

            unique_callees = []
            has_var_call = False
            var_entries = []
            if need_down:
                raw_callees = []
                for r in callee_index.get((target_home_lib, target_name), []):
                    s_lib = clean_val(r.get("source_lib", ""))
                    t_lib = clean_val(r.get("target_lib", "")) or "*LIBL"
                    t_obj = clean_val(r.get("target_obj", ""))
                    o_type = clean_val(r.get("object_type", ""))
                    f_use = clean_text(r.get("file_usage", "")).strip()
                    if t_obj == "*VARIABLE":
                        has_var_call = True
                    t_desc = get_scoped_desc_rel(t_lib, t_obj, library_list, obj_type=o_type, fallback_desc=r.get("target_desc", ""))
                    raw_callees.append((s_lib, t_lib, t_obj, t_desc, o_type, f_use))

                var_entries = list(VAR_CACHE.get((target_home_lib, target_name), []))
                if not var_entries:
                    for (vlb, vpg), vent in VAR_CACHE.items():
                        if vpg == target_name and (vlb in scope_set or vlb in DYNAMIC_LIBS or target_home_lib in DYNAMIC_LIBS):
                            var_entries.extend(vent)
                for v in var_entries:
                    if v["resolution_type"] == "RESOLVED_LITERAL" and v["resolved_obj"]:
                        r_obj = v["resolved_obj"]
                        r_home = next((lb for lb in library_list if lb in OBJ_HOME_LIBS.get(r_obj, [])), "*LIBL")
                        r_desc = get_scoped_desc_rel(r_home, r_obj, library_list, obj_type="*PGM")
                        raw_callees.append((target_home_lib, r_home, r_obj, r_desc, "*PGM", f"Dynamic via [{v['var_name']}]"))

                unique_callees = _dedupe_callees_rel(raw_callees)

            unique_callers = []
            if need_up:
                objects_to_check = [(target_home_lib, target_name, "Caller / Direct Access")]
                for lf_lib, lf_name in DBR_CACHE.get((target_home_lib, target_name), []):
                    objects_to_check.append((lf_lib, lf_name, f"Accessed via LF [{lf_lib}/{lf_name}]"))

                seen_caller_keys = set()
                for obj_lib, obj_name, base_role in objects_to_check:
                    first_libl_winner = next((lb for lb in library_list if lb in OBJ_HOME_LIBS.get(obj_name, [])), None)
                    accepts_libl = (obj_lib in DYNAMIC_LIBS or first_libl_winner is None or first_libl_winner == obj_lib)
                    for r in caller_index.get(obj_name, []):
                        s_lib = clean_val(r.get("source_lib", ""))
                        s_pgm = clean_val(r.get("source_pgm", ""))
                        t_lib = clean_val(r.get("target_lib", "")) or "*LIBL"
                        o_type = clean_val(r.get("object_type", ""))
                        if s_lib not in scope_set:
                            continue
                        if t_lib in DYNAMIC_LIBS:
                            if not accepts_libl:
                                continue
                        else:
                            if obj_lib not in DYNAMIC_LIBS and t_lib != obj_lib:
                                continue
                        dedup_key = (s_lib, s_pgm, obj_lib, obj_name)
                        if dedup_key in seen_caller_keys:
                            continue
                        seen_caller_keys.add(dedup_key)
                        s_desc = get_scoped_desc_rel(s_lib, s_pgm, library_list, fallback_desc=r.get("source_desc", ""))
                        ref_mode = t_lib if t_lib not in DYNAMIC_LIBS else "*LIBL"
                        role_details = f"Dynamic via *VARIABLE [{r.get('_var_name', '')}]" if r.get("_is_dynamic_var") else base_role
                        unique_callers.append((s_lib, s_pgm, s_desc, o_type, ref_mode, role_details))

            target_desc_found = get_scoped_desc_rel(target_home_lib, target_name, library_list)
            target_exists = bool(
                unique_callees or unique_callers or target_desc_found
                or lf_pairs or target_home_lib in OBJ_HOME_LIBS.get(target_name, [])
            )

            var_summary_str = ""
            if var_entries:
                v_names = list(dict.fromkeys([v["var_name"] for v in var_entries if v.get("var_name") and v["var_name"] != "*VARIABLE"]))
                v_res = list(dict.fromkeys([v["resolved_obj"] for v in var_entries if v.get("resolved_obj")]))
                if v_names:
                    var_summary_str = f"Variabel [{', '.join(v_names[:3])}]" + (f" ← {', '.join(v_res[:3])}" if v_res else " · Cek tab ⚡ Trace *VARIABLE")
            callee_list_out = []
            for c in unique_callees:
                c_desc = c[3]
                c_use = c[5]
                if c[2] == "*VARIABLE":
                    c_desc = var_summary_str or "Panggilan program dinamis via variabel · Klik tab ⚡ Trace *VARIABLE untuk lacak pengisinya"
                callee_list_out.append({
                    "src_lib": c[0], "tgt_lib": c[1], "obj_name": c[2],
                    "desc": c_desc, "type": c[4], "usage": c_use,
                })
                table_rows.append([
                    f"{target_home_lib}/{target_name}", c[0], target_name, target_desc_found,
                    c[1], c[2], c_desc, c[4], c[5], "1. DIPANGGIL OLEH TARGET (CALLEE)"
                ])

            caller_list_out = []
            for cl in unique_callers:
                caller_list_out.append({
                    "src_lib": cl[0], "src_pgm": cl[1], "desc": cl[2],
                    "type": cl[3], "ref_lib": cl[4], "role": cl[5],
                })
                table_rows.append([
                    f"{target_home_lib}/{target_name}", cl[0], cl[1], cl[2],
                    target_home_lib, target_name, target_desc_found, cl[3], f"{cl[5]} ({cl[4]})", "2. MEMANGGIL TARGET (CALLER)"
                ])

            for v in var_entries:
                var_debug_rows.append([
                    f"{target_home_lib}/{target_name}",
                    v["src_location"], v["detection_method"], v["var_name"] or "-",
                    v["resolved_obj"] or "-", v["resolution_type"], v["evidence_line"]
                ])

            results_data.append({
                "target_lib": target_home_lib,
                "target_name": target_name,
                "desc": target_desc_found,
                "exists": target_exists,
                "has_var_call": has_var_call,
                "lf_pairs": [{"lib": lf[0], "file": lf[1], "desc": get_scoped_desc_rel(lf[0], lf[1], library_list, obj_type="*FILE")} for lf in lf_pairs],
                "callees": callee_list_out,
                "callers": caller_list_out,
                "var_entries": var_entries,
            })

    elapsed_ms = (time.perf_counter() - t_start) * 1000
    return {
        "targets": [f"{lb}/{nm}" for lb, nm in target_pairs],
        "data": results_data,
        "table_rows": table_rows,
        "var_debug_rows": var_debug_rows,
        "elapsed_ms": round(elapsed_ms, 2),
    }


def build_rel_report_txt(analysis_result, library_list):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "=" * 140,
        f" REPORT GENERATED : {ts} | MODE: SHARED DISK/RAM CACHE",
        f" SYSTEM COPYRIGHT : {APP_COPYRIGHT}",
        f" SCOPE LIBRARIES  : {', '.join(library_list)} (Urutan *LIBL)",
        f" TARGET OBJECTS   : {', '.join(analysis_result.get('targets', []))} (Total: {len(analysis_result.get('targets', []))})",
        f" KECEPATAN CARI   : {analysis_result.get('elapsed_ms', 0)} ms (0 query ke AS/400)",
        "=" * 140,
    ]

    for idx_t, res in enumerate(analysis_result.get("data", []), 1):
        lines.append(f"\n{'#' * 140}")
        lines.append(f" [{idx_t}/{len(analysis_result.get('data', []))}] ANALISIS DAMPAK MENYELURUH : {res['target_lib']} / {res['target_name']}")
        if not res["exists"]:
            lines.append(f" [!] Peringatan: Objek '{res['target_name']}' TIDAK DITEMUKAN pada scope [{', '.join(library_list)}]!")
            lines.append(f"{'#' * 140}")
            continue
        if res["lf_pairs"]:
            lines.append(" Terdeteksi sebagai PF dengan turunan LF:")
            for lf in res["lf_pairs"]:
                lines.append(f"   - {lf['lib']}/{lf['file']:<10} : {lf['desc']}" if lf["desc"] else f"   - {lf['lib']}/{lf['file']}")
        if res["desc"]:
            lines.append(f" Deskripsi Target : {res['desc']}")
        lines.append(f"{'#' * 140}")

        lines.append("\n[1] OBJEK / FILE YANG DIPANGGIL OLEH TARGET (DOWNSTREAM / CALLEE):")
        if res["callees"]:
            lines.append(f" {'No':<4} | {'Src Lib':<10} | {'Type':<8} | {'Tgt Lib':<10} | {'Object Name':<12} | {'File Usage / Details':<28} | {'Description'}")
            lines.append("-" * 140)
            for idx_c, c in enumerate(res["callees"], 1):
                lines.append(f" {idx_c:<4} | {c['src_lib']:<10} | {c['type']:<8} | {c['tgt_lib']:<10} | {c['obj_name']:<12} | {c['usage']:<28} | {c['desc']}")
        else:
            lines.append("    (Tidak ada referensi objek dipanggil)")

        lines.append("\n[2] PEMANGGIL OBJEK INI (UPSTREAM / WHERE-USED - STRICT RELASI):")
        if res["callers"]:
            lines.append(f" {'No':<4} | {'Type':<8} | {'Caller Lib':<10} | {'Caller PGM':<12} | {'Ref Lib':<10} | {'Role / Details':<34} | {'Description'}")
            lines.append("-" * 140)
            for idx_cl, cl in enumerate(res["callers"], 1):
                lines.append(f" {idx_cl:<4} | {cl['type']:<8} | {cl['src_lib']:<10} | {cl['src_pgm']:<12} | {cl['ref_lib']:<10} | {cl['role']:<34} | {cl['desc']}")
        else:
            lines.append("    (Tidak ada program lain dalam scope yang memanggil objek ini)")

        if res["has_var_call"] or res["var_entries"]:
            lines.append("\n[3] DETAIL DEBUG TRACE *VARIABLE (LOKASI SOURCE & BUKTI BARIS KODE):")
            if res["var_entries"]:
                lines.append(f" {'No':<4} | {'Source Location':<30} | {'Method':<24} | {'Var':<12} | {'Resolved':<10} | {'Status':<18} | {'Evidence Line'}")
                lines.append("-" * 140)
                for idx_v, v in enumerate(res["var_entries"], 1):
                    r_disp = v.get("resolved_obj") or "-"
                    v_disp = v.get("var_name") or "-"
                    lines.append(
                        f" {idx_v:<4} | {v.get('src_location', ''):<30} | {v.get('detection_method', ''):<24} | "
                        f"{v_disp:<12} | {r_disp:<10} | {v.get('resolution_type', ''):<18} | {v.get('evidence_line', '')}"
                    )
            else:
                lines.append("    [i] Program ini memanggil *VARIABLE tapi belum pernah di-trace.")

    def _fmt_lf_keys(keys_list):
        out = []
        for k in (keys_list or []):
            if isinstance(k, dict):
                fld = k.get("field", "")
                ord_s = k.get("order", "ASC")
                out.append(f"{fld} ({ord_s})" if fld else "")
            else:
                out.append(str(k))
        return ", ".join(x for x in out if x)

    def _fmt_lf_so(so_list):
        out = []
        for s in (so_list or []):
            if isinstance(s, dict):
                parts = [s.get("rule", ""), s.get("field", ""), s.get("comp", ""), s.get("value", "")]
                out.append(" ".join(p for p in parts if p))
            else:
                out.append(str(s))
        return "; ".join(x for x in out if x)

    lf_details = analysis_result.get("lf_details") or []
    if lf_details:
        lines.append(f"\n{'=' * 140}")
        lines.append(f" [LF RELASI] DAFTAR LOGICAL FILE TERKAIT ({len(lf_details)} LF)")
        lines.append("=" * 140)
        lines.append(f" {'No':<4} | {'PF':<18} | {'LF':<18} | {'Unique':<6} | {'Key Fields':<36} | {'Select/Omit':<24} | {'Description'}")
        lines.append("-" * 140)
        for idx_lf, lf in enumerate(lf_details, 1):
            pf_lbl = f"{lf.get('pf_lib', '')}/{lf.get('pf_name', '')}".strip("/")
            lf_lbl = f"{lf.get('lf_lib', '')}/{lf.get('lf_name', '')}".strip("/")
            keys_s = _fmt_lf_keys(lf.get("keys")) or "-"
            so_s = _fmt_lf_so(lf.get("select_omit")) or "-"
            uniq_s = "YES" if lf.get("unique") else "NO"
            lines.append(
                f" {idx_lf:<4} | {pf_lbl:<18} | {lf_lbl:<18} | {uniq_s:<6} | {keys_s[:36]:<36} | {so_s[:24]:<24} | {lf.get('desc', '')}"
            )

    return "\n".join(lines) + "\n"


def build_rel_xlsx_bytes(table_rows, var_debug_rows, lf_details=None):
    """Membangun Excel Relasi (.xlsx) 2-3 sheet (Full Impact Analysis, Variable Debug Trace, opsional LF Relasi) 100% pure stdlib."""
    headers_main = [
        "Target Analyzed",
        "Source Library", "Source Object", "Source Desc",
        "Target Library", "Target Object", "Target Desc",
        "Object Type", "Details / Usage", "Analysis Direction"
    ]
    headers_var = [
        "Target Analyzed", "Source Location", "Detection Method",
        "Variable Name", "Resolved Object", "Resolution Status", "Evidence Line"
    ]
    r_main = table_rows if table_rows else [["(Tidak ada relasi)", "", "", "", "", "", "", "", "", ""]]
    r_var = var_debug_rows if var_debug_rows else [["(Tidak ada *VARIABLE)", "", "", "", "", "", ""]]

    sheets = [
        ("Full Impact Analysis", headers_main, r_main),
        ("Variable Debug Trace", headers_var, r_var),
    ]
    if lf_details:
        def _fmt_k(kl):
            out = []
            for k in (kl or []):
                if isinstance(k, dict):
                    fld = k.get("field", "")
                    ord_s = k.get("order", "ASC")
                    out.append(f"{fld} ({ord_s})" if fld else "")
                else:
                    out.append(str(k))
            return ", ".join(x for x in out if x)

        def _fmt_so(sl):
            out = []
            for s in (sl or []):
                if isinstance(s, dict):
                    parts = [s.get("rule", ""), s.get("field", ""), s.get("comp", ""), s.get("value", "")]
                    out.append(" ".join(p for p in parts if p))
                else:
                    out.append(str(s))
            return "; ".join(x for x in out if x)

        headers_lf = [
            "PF Library", "PF Name", "LF Library", "LF Name",
            "Description", "Unique", "Key Fields", "Select / Omit",
        ]
        r_lf = [
            [
                lf.get("pf_lib", ""),
                lf.get("pf_name", ""),
                lf.get("lf_lib", ""),
                lf.get("lf_name", ""),
                lf.get("desc", ""),
                "YES" if lf.get("unique") else "NO",
                _fmt_k(lf.get("keys")),
                _fmt_so(lf.get("select_omit")),
            ]
            for lf in lf_details
        ]
        sheets.append(("LF Relasi", headers_lf, r_lf))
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
        '<fill><patternFill patternType="solid"><fgColor rgb="FF0F4C81"/><bgColor indexed="64"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFF8FAFC"/><bgColor indexed="64"/></patternFill></fill>'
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
        content_types.append(f'<Override PartName="/xl/worksheets/sheet{idx_s}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>')
        wb_sheets.append(f'<sheet name="{xml_escape(sname)}" sheetId="{idx_s}" r:id="rId{idx_s}"/>')
        wb_rels.append(f'<Relationship Id="rId{idx_s}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{idx_s}.xml"/>')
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


def _apply_session_fallback_rel(res, last_analysis, scope_libs, conn=None, job_libl=None, host_key=""):
    """
    v8.0 Enhanced Fallback:
    Jika program sedang terbuka di Baca Source namun library belum masuk folder cache/,
    isikan Callee/Downstream dari hasil analisis sesi DAN perkaya TGT LIB + deskripsi objek asli
    melalui QSYS2.OBJECT_STATISTICS (bila koneksi aktif).
    """
    payload = (last_analysis or {}).get("payload") if isinstance(last_analysis, dict) else None
    loaded_obj = clean_val((last_analysis or {}).get("obj_name") or "") if isinstance(last_analysis, dict) else ""
    meta_dict = (payload.get("meta") or {}) if isinstance(payload, dict) else {}
    meta_prog = clean_val(meta_dict.get("program") or "")
    loaded_lib = meta_prog.split("/", 1)[0] if "/" in meta_prog else ""
    loaded_short = meta_prog.split("/", 1)[-1] if meta_prog else loaded_obj
    impact = (payload.get("impact") or {}) if isinstance(payload, dict) else {}

    for item in (res.get("data") or []):
        t_nm = clean_val(item.get("target_name") or "")
        if not t_nm:
            continue

        # Jika target BUKAN program RPG yang sedang terbuka di Baca Source (mis. program CL/CLLE/COBOL),
        # dan cache masih kosong namun koneksi AS/400 aktif -> jalankan quick DSPPGMREF 1-objek untuk Callee!
        if t_nm != loaded_short:
            if not item.get("callees") and conn is not None:
                t_exp_lib = "" if clean_val(item.get("target_lib") or "") in DYNAMIC_LIBS else clean_val(item.get("target_lib") or "")
                stat_t = quick_lookup_object_statistics(
                    conn, t_nm, scope_libs, obj_type="*ALL", explicit_lib=t_exp_lib, job_libl=job_libl, host_key=host_key
                )
                if stat_t.get("text") and not item.get("desc"):
                    item["desc"] = stat_t["text"]
                if stat_t.get("lib") and stat_t["lib"] not in DYNAMIC_LIBS:
                    item["target_lib"] = stat_t["lib"]
                if stat_t.get("type") in ("*PGM", "*SRVPGM", "*ALL"):
                    try:
                        pr = fetch_pgmref_ram(conn, t_nm, scope_libs, {}, explicit_lib=item.get("target_lib", ""), job_libl=job_libl)
                        if pr.get("found"):
                            s_lb = pr.get("pgm_lib") or item.get("target_lib") or (scope_libs[0] if scope_libs else "*LIBL")
                            item["target_lib"] = s_lb
                            live_cals = []
                            for fn, finfo in sorted((pr.get("files") or {}).items()):
                                st_f = quick_lookup_object_statistics(conn, fn, scope_libs, obj_type="*FILE", explicit_lib=finfo.get("lib", ""), job_libl=job_libl, host_key=host_key)
                                live_cals.append({
                                    "src_lib": s_lb, "tgt_lib": st_f.get("lib") or finfo.get("lib") or "*LIBL",
                                    "obj_name": fn, "desc": st_f.get("text") or "[Live DSPPGMREF]",
                                    "type": "*FILE", "usage": translate_file_usage_rel(finfo.get("usage", 0)),
                                })
                            for pp in (pr.get("programs") or []):
                                st_p = quick_lookup_object_statistics(conn, pp["name"], scope_libs, obj_type="*PGM", explicit_lib=pp.get("lib", ""), job_libl=job_libl, host_key=host_key)
                                live_cals.append({
                                    "src_lib": s_lb, "tgt_lib": st_p.get("lib") or pp.get("lib") or "*LIBL",
                                    "obj_name": pp["name"], "desc": st_p.get("text") or "[Live DSPPGMREF]",
                                    "type": "*PGM", "usage": "Call / Bound",
                                })
                            for sp in (pr.get("srvpgms") or []):
                                st_s = quick_lookup_object_statistics(conn, sp["name"], scope_libs, obj_type="*SRVPGM", explicit_lib=sp.get("lib", ""), job_libl=job_libl, host_key=host_key)
                                live_cals.append({
                                    "src_lib": s_lb, "tgt_lib": st_s.get("lib") or sp.get("lib") or "*LIBL",
                                    "obj_name": sp["name"], "desc": st_s.get("text") or "[Live DSPPGMREF]",
                                    "type": "*SRVPGM", "usage": "Bound SrvPgm",
                                })
                            for da in (pr.get("dtaaras") or []):
                                st_d = quick_lookup_object_statistics(conn, da["name"], scope_libs, obj_type="*DTAARA", explicit_lib=da.get("lib", ""), job_libl=job_libl, host_key=host_key)
                                live_cals.append({
                                    "src_lib": s_lb, "tgt_lib": st_d.get("lib") or da.get("lib") or "*LIBL",
                                    "obj_name": da["name"], "desc": st_d.get("text") or "[Live DSPPGMREF]",
                                    "type": "*DTAARA", "usage": "Data Area",
                                })
                            if live_cals:
                                item["callees"] = live_cals
                                item["exists"] = True
                                item["from_session_fallback"] = True
                                for lc in live_cals:
                                    res["table_rows"].append([
                                        f"{item['target_lib']}/{item['target_name']}", lc["src_lib"], item["target_name"],
                                        item.get("desc", ""), lc["tgt_lib"], lc["obj_name"], lc["desc"],
                                        lc["type"], lc["usage"], "1. DIPANGGIL OLEH TARGET (LIVE DSPPGMREF)"
                                    ])
                    except Exception:
                        pass
            continue
        if not item.get("desc"):
            item["desc"] = meta_dict.get("obj_desc") or quick_lookup_object_statistics(
                conn, t_nm, scope_libs, obj_type="*PGM", explicit_lib=loaded_lib, job_libl=job_libl, host_key=host_key
            ).get("text", "")
        if item.get("callees") or item.get("callers"):
            continue
        fb_callees = []
        src_lib = loaded_lib or item.get("target_lib") or (scope_libs[0] if scope_libs else "*LIBL")
        for c in (impact.get("crud") or []):
            fn = c.get("name", "")
            stat = quick_lookup_object_statistics(
                conn, fn, scope_libs, obj_type="*FILE", explicit_lib="", job_libl=job_libl, host_key=host_key
            )
            ops_str = "/".join(c.get("ops") or []) or "I/O"
            src_str = "+".join(c.get("sources") or [])
            fmts = ", ".join(c.get("formats") or [])
            extra_info = f"{src_str}" + (f" · Fmt: {fmts}" if fmts else "")
            real_desc = stat.get("text") or f"[Sesi] {extra_info}"
            fb_callees.append({
                "src_lib": src_lib,
                "tgt_lib": stat.get("lib") or "*LIBL",
                "obj_name": fn,
                "desc": real_desc,
                "type": stat.get("type") or "*FILE",
                "usage": ops_str,
            })
        has_fb_var = False
        for cl in (impact.get("calls") or []):
            pnm = cl.get("program", "")
            is_var_call = bool(cl.get("is_var")) or (pnm == "*VARIABLE")
            v_nm = cl.get("var_name") or ""
            v_hints = cl.get("var_hints") or []
            if is_var_call:
                has_fb_var = True
                hint_txt = f" ← diisi: {', '.join(v_hints)}" if v_hints else " · Cek tab ⚡ Trace *VARIABLE"
                fb_callees.append({
                    "src_lib": src_lib,
                    "tgt_lib": "*LIBL",
                    "obj_name": "*VARIABLE",
                    "var_name": v_nm,
                    "desc": f"Panggilan dinamis via variabel [{v_nm or '*VAR'}]{hint_txt}",
                    "type": "*PGM",
                    "usage": f"Dynamic via [{v_nm}] ({cl.get('count', 1)}x)" if v_nm else f"Dynamic Call ({cl.get('count', 1)}x)",
                })
                continue
            cl_lib = cl.get("lib") or ""
            stat = quick_lookup_object_statistics(
                conn, pnm, scope_libs, obj_type="*PGM", explicit_lib=cl_lib, job_libl=job_libl, host_key=host_key
            )
            fb_callees.append({
                "src_lib": src_lib,
                "tgt_lib": stat.get("lib") or cl_lib or "*LIBL",
                "obj_name": pnm,
                "desc": stat.get("text") or "[Sesi] External CALL",
                "type": stat.get("type") or "*PGM",
                "usage": f"Call ({cl.get('count', 1)}x)",
            })
        for da in (impact.get("dtaaras") or []):
            dnm = da.get("name", "")
            dlb = da.get("lib") or ""
            stat = quick_lookup_object_statistics(
                conn, dnm, scope_libs, obj_type="*DTAARA", explicit_lib=dlb, job_libl=job_libl, host_key=host_key
            )
            fb_callees.append({
                "src_lib": src_lib,
                "tgt_lib": stat.get("lib") or dlb or "*LIBL",
                "obj_name": dnm,
                "desc": stat.get("text") or f"[Sesi] {da.get('source', 'DTAARA')}",
                "type": "*DTAARA",
                "usage": "Data Area",
            })
        for sp in (impact.get("srvpgms") or []):
            snm = sp.get("name", "")
            slb = sp.get("lib") or ""
            stat = quick_lookup_object_statistics(
                conn, snm, scope_libs, obj_type="*SRVPGM", explicit_lib=slb, job_libl=job_libl, host_key=host_key
            )
            fb_callees.append({
                "src_lib": src_lib,
                "tgt_lib": stat.get("lib") or slb or "*LIBL",
                "obj_name": snm,
                "desc": stat.get("text") or "[Sesi] Service Program",
                "type": "*SRVPGM",
                "usage": "Bound SrvPgm",
            })
        if has_fb_var:
            item["has_var_call"] = True
            if not item.get("var_entries") and (impact.get("var_traces") or []):
                item["var_entries"] = list(impact.get("var_traces") or [])
                for vt in item["var_entries"]:
                    res.setdefault("var_debug_rows", []).append([
                        f"{loaded_lib or item['target_lib']}/{item['target_name']}",
                        vt.get("src_location", ""), vt.get("detection_method", ""),
                        vt.get("var_name", "-"), vt.get("resolved_obj", "-") or "-",
                        vt.get("resolution_type", ""), vt.get("evidence_line", ""),
                    ])
        if fb_callees:
            item["callees"] = fb_callees
            item["exists"] = True
            item["from_session_fallback"] = True
            if loaded_lib:
                item["target_lib"] = loaded_lib
            for fc in fb_callees:
                res["table_rows"].append([
                    f"{item['target_lib']}/{item['target_name']}", fc["src_lib"], item["target_name"],
                    item.get("desc", ""), fc["tgt_lib"], fc["obj_name"], fc["desc"],
                    fc["type"], fc["usage"], "1. DIPANGGIL OLEH TARGET (SESI FALLBACK)"
                ])
    return res


def _guess_obj_type_rel(lib_nm, obj_nm, cur_item=None):
    u_lb = clean_val(lib_nm)
    u_nm = clean_val(obj_nm)
    with _REL_INDEX_LOCK:
        if (u_lb, u_nm) in DBR_CACHE:
            return "*FILE"
        if (u_lb, u_nm) in callee_index:
            return "*PGM"
        for tp in ("*PGM", "*SRVPGM", "*FILE", "*MODULE", "*DTAARA", "*CMD"):
            if (u_lb, u_nm, tp) in DESC_CACHE_TYPED:
                return tp
        for r in caller_index.get(u_nm, []):
            ot = clean_val(r.get("object_type", ""))
            if ot:
                return ot
    if cur_item and (cur_item.get("lf_pairs") or []):
        return "*FILE"
    return "*PGM"


def build_multilevel_impact_tree(library_list, raw_targets, max_depth=3, direction="downstream", last_analysis=None, conn=None, job_libl=None, host_key="", max_nodes=800):
    """
    v8.6 Multi-Level Impact Tree (hingga 10 level, <5 ms O(1) murni RAM Shared Cache):
    - TIDAK memicu banjir query live ODBC di dalam loop anak (mencegah hang/timeout).
    - Session fallback (RAM last_analysis, conn=None) dipakai khusus pada root level 0.
    - Deteksi tipe root (*FILE / *PGM / *SRVPGM), sertakan turunan PF -> LF di downstream,
      dan tampilkan *VARIABLE sebagai leaf node informatif (beserta hasil trace literalnya).
    - Mengembalikan flat `edges` lengkap untuk Tabel Detail Impact Tree serta `other_dir_count`.
    """
    t0 = time.perf_counter()
    depth_cap = max(1, min(10, int(max_depth or 3)))
    dir_mode = "upstream" if str(direction or "").lower() == "upstream" else "downstream"
    scope_libs = list(dict.fromkeys([clean_val(lb) for lb in (library_list or []) if clean_val(lb)]))
    scope_set = set(scope_libs)
    target_pairs = _resolve_target_pairs_rel(raw_targets, scope_libs, scope_set)

    hop_cache = {}
    expanded_min_level = {}

    def _get_single_hop(lib_nm, obj_nm, allow_session_fb=False):
        q_dir = "both" if allow_session_fb else dir_mode
        key = (lib_nm, obj_nm, q_dir, bool(allow_session_fb))
        if key in hop_cache:
            return hop_cache[key]
        tok = f"{lib_nm}/{obj_nm}" if (lib_nm and not lib_nm.startswith("*")) else obj_nm
        one = analyze_full_impact_local(scope_libs, [tok], direction=q_dir)
        if allow_session_fb and last_analysis:
            # Penting: conn=None agar 100% RAM (0 query live ODBC di dalam tree walk!)
            _apply_session_fallback_rel(one, last_analysis, scope_libs, conn=None, job_libl=job_libl, host_key=host_key)
        item = (one.get("data") or [{}])[0]
        hop_cache[key] = item
        return item

    total_nodes = [0]
    cycles_found = [0]
    max_reached = [0]
    truncated_any = [False]
    flat_edges = []
    other_dir_total = [0]

    def _walk(lib_nm, obj_nm, obj_type, usage_lbl, desc_lbl, level, path_set):
        total_nodes[0] += 1
        max_reached[0] = max(max_reached[0], level)
        cur_item = _get_single_hop(lib_nm, obj_nm, allow_session_fb=(level == 0)) if (
            level == 0 or obj_type in ("*PGM", "*SRVPGM", "*FILE", "*MODULE")
        ) else {}
        eff_lib = cur_item.get("target_lib") or lib_nm or "*LIBL"
        eff_desc = desc_lbl or cur_item.get("desc") or ""
        eff_type = _guess_obj_type_rel(eff_lib, obj_nm, cur_item) if level == 0 else obj_type
        node_key = f"{eff_lib}/{obj_nm}"
        cur_path = path_set | {node_key}

        if level == 0:
            if dir_mode == "downstream":
                other_dir_total[0] += len(cur_item.get("callers") or [])
            else:
                other_dir_total[0] += len(cur_item.get("callees") or []) + len(cur_item.get("lf_pairs") or [])

        node = {
            "id": f"IT_{total_nodes[0]:04d}",
            "lib": eff_lib,
            "name": obj_nm,
            "type": eff_type,
            "usage": usage_lbl,
            "desc": eff_desc,
            "level": level,
            "cycle": False,
            "truncated": False,
            "children": [],
        }

        if level >= depth_cap:
            return node
        if total_nodes[0] >= max_nodes:
            node["truncated"] = True
            truncated_any[0] = True
            return node
        if level > 0 and node_key in expanded_min_level and expanded_min_level[node_key] <= level:
            node["truncated"] = True
            return node
        expanded_min_level[node_key] = level

        children_specs = []
        if dir_mode == "downstream":
            if level > 0 and eff_type not in ("*PGM", "*SRVPGM", "*MODULE", "*FILE"):
                return node
            if eff_type == "*FILE":
                for lf in (cur_item.get("lf_pairs") or []):
                    lf_lb = lf.get("lib") or eff_lib
                    lf_nm = lf.get("file") or ""
                    if lf_nm:
                        children_specs.append((lf_lb, lf_nm, "*FILE", "Turunan LF (DBR)", lf.get("desc") or ""))
            else:
                for c in (cur_item.get("callees") or []):
                    cnm = c.get("obj_name", "")
                    if not cnm:
                        continue
                    clib = c.get("tgt_lib") or "*LIBL"
                    if clib in DYNAMIC_LIBS and cnm != "*VARIABLE":
                        with _REL_INDEX_LOCK:
                            homes = OBJ_HOME_LIBS.get(cnm, [])
                            clib = next((lb for lb in scope_libs if lb in homes), clib)
                    children_specs.append((clib, cnm, c.get("type") or "*PGM", c.get("usage") or "", c.get("desc") or ""))
        else:
            for cl in (cur_item.get("callers") or []):
                cnm = cl.get("src_pgm", "")
                clib = cl.get("src_lib") or "*LIBL"
                if not cnm:
                    continue
                c_tp = _guess_obj_type_rel(clib, cnm)
                children_specs.append((clib, cnm, c_tp, cl.get("role") or "Caller", cl.get("desc") or ""))

        seen_child_keys = set()
        for clib, cnm, ctyp, cuse, cdesc in children_specs:
            ckey = f"{clib}/{cnm}"
            if ckey in seen_child_keys:
                continue
            seen_child_keys.add(ckey)

            if total_nodes[0] >= max_nodes:
                node["truncated"] = True
                truncated_any[0] = True
                break

            is_var_leaf = (cnm == "*VARIABLE")
            is_cyc = (not is_var_leaf) and (
                (ckey in cur_path)
                or (f"*LIBL/{cnm}" in cur_path)
                or any(pk.endswith(f"/{cnm}") for pk in cur_path if clib in DYNAMIC_LIBS)
            )
            flat_edges.append({
                "level": level + 1,
                "parent": node_key,
                "child": ckey,
                "child_lib": clib,
                "child_name": cnm,
                "type": ctyp,
                "usage": cuse,
                "desc": cdesc,
                "cycle": is_cyc,
            })

            if is_cyc or is_var_leaf:
                if is_cyc:
                    cycles_found[0] += 1
                total_nodes[0] += 1
                max_reached[0] = max(max_reached[0], level + 1)
                node["children"].append({
                    "id": f"IT_{total_nodes[0]:04d}",
                    "lib": clib,
                    "name": cnm,
                    "type": ctyp,
                    "usage": cuse,
                    "desc": cdesc,
                    "level": level + 1,
                    "cycle": is_cyc,
                    "truncated": False,
                    "children": [],
                })
                continue

            child_nd = _walk(clib, cnm, ctyp, cuse, cdesc, level + 1, cur_path | {ckey})
            node["children"].append(child_nd)

        return node

    trees = []
    for t_lib, t_name in target_pairs:
        root_key = f"{t_lib}/{t_name}"
        trees.append(_walk(t_lib, t_name, "*PGM", "TARGET ROOT", "", 0, {root_key}))

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    return {
        "direction": dir_mode,
        "other_dir": "upstream" if dir_mode == "downstream" else "downstream",
        "other_dir_count": other_dir_total[0],
        "max_depth_requested": depth_cap,
        "max_depth_reached": max_reached[0],
        "total_nodes": total_nodes[0],
        "cycles_detected": cycles_found[0],
        "truncated": truncated_any[0],
        "elapsed_ms": elapsed_ms,
        "trees": trees,
        "edges": flat_edges,
    }




def _bg_sync_worker(conn_or_sess, mode, lib_list, user_id, client_ip, owns_lock=True):
    """Background worker sinkronisasi cache relasi bersama (terkunci via _SYNC_LOCK + sess.db_lock)."""
    sess_obj = conn_or_sess if hasattr(conn_or_sess, "lock") else None
    sess_db_lock = sess_obj.db_lock if (sess_obj is not None and hasattr(sess_obj, "db_lock")) else (
        sess_obj.lock if sess_obj is not None else threading.RLock()
    )
    sess_lock = sess_obj.lock if sess_obj is not None else threading.RLock()
    conn = sess_obj.conn if sess_obj is not None else conn_or_sess
    def log_sync(msg):
        stamp = datetime.datetime.now().strftime("%H:%M:%S")
        full_line = f"[{stamp}] {msg}"
        with _SYNC_STATE_LOCK:
            SERVER_SYNC_STATE["logs"].append(full_line)
        _log_server(f"[REL-SYNC] {full_line}")

    def set_st(**kwargs):
        with _SYNC_STATE_LOCK:
            SERVER_SYNC_STATE.update(kwargs)

    try:
        set_st(running=True, user=user_id, ip=client_ip, mode=mode, percent=5, error="")
        log_sync(f"Memulai sync ({mode.upper()}) untuk [{', '.join(lib_list)}] oleh {user_id} ({client_ip})...")

        def _active_conn():
            if sess_obj is not None:
                with sess_lock:
                    c_now = sess_obj.conn
            else:
                c_now = conn
            if c_now is None:
                raise RuntimeError("Koneksi AS/400 ditutup saat proses sinkronisasi.")
            return c_now

        total_libs = max(1, len(lib_list))
        if mode == "full":
            for idx_l, lb in enumerate(lib_list, 1):
                set_st(
                    stage=f"Full Re-Sync & Prune [{idx_l}/{total_libs}]: {lb}",
                    percent=10 + int(((idx_l - 1) / total_libs) * 80),
                )
                with sess_db_lock:
                    sync_full_library_sqlite(_active_conn(), lb, lib_list, log_fn=log_sync)
        elif mode == "batch_var":
            set_st(stage="Memindai program dengan *VARIABLE...", percent=10)
            rebuild_all_memory_indexes()
            with _REL_INDEX_LOCK:
                scope_set = set(lib_list)
                var_pgms = [
                    (sl, sp) for (sl, sp), rws in callee_index.items()
                    if sl in scope_set and any(clean_val(x.get("target_obj", "")) == "*VARIABLE" for x in rws)
                ]
            log_sync(f"Ditemukan {len(var_pgms)} program dengan *VARIABLE.")
            for idx_v, (sl, sp) in enumerate(var_pgms, 1):
                set_st(
                    stage=f"Trace *VARIABLE [{idx_v}/{len(var_pgms)}]: {sl}/{sp}",
                    percent=10 + int((idx_v / max(1, len(var_pgms))) * 80),
                )
                with sess_db_lock:
                    with sess_lock:
                        jlibl = list(sess_obj.libl_cache) if sess_obj is not None else None
                        rcache = sess_obj.shared_ram_cache if sess_obj is not None else None
                    trace_variable_calls_for_program(_active_conn(), sl, sp, lib_list, log_fn=log_sync, job_libl=jlibl, ram_cache=rcache)
        else:
            for idx_l, lb in enumerate(lib_list, 1):
                set_st(
                    stage=f"Delta Upsert [{idx_l}/{total_libs}]: {lb}",
                    percent=10 + int(((idx_l - 1) / total_libs) * 80),
                )
                with sess_db_lock:
                    sync_delta_library_sqlite(_active_conn(), lb, lib_list, log_fn=log_sync)

        set_st(stage="Membangun ulang indeks O(1) di RAM...", percent=95)
        cnt = rebuild_all_memory_indexes()
        set_st(stage="Selesai", percent=100)
        log_sync(f"Selesai! Indeks RAM diperbarui ({cnt} relasi siap dipakai semua laptop LAN).")
    except Exception as e:
        set_st(error=str(e), stage="Error")
        log_sync(f"[ERROR] Sinkronisasi terhenti: {e}")
    finally:
        set_st(running=False)
        if owns_lock:
            try:
                _SYNC_LOCK.release()
            except RuntimeError:
                pass




