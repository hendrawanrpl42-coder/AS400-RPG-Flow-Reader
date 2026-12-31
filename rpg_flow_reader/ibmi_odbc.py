"""IBM i ODBC connection, 3-layer source reader, copybook loader, PGMREF & file metadata."""

import re
import struct
import threading
import time
from collections import OrderedDict, defaultdict

from .config import (
    CONN_ERROR_SQLSTATES,
    DRIVER_RETRY_SQLSTATES,
    HAS_PYODBC,
    IBMI_IDENT,
    IBM_PGM_RUNTIME_PREFIXES,
    IBM_SRVPGM_RUNTIME_PREFIXES,
    _log_server,
    pyodbc,
)
from .analyzer.helpers import _split_inline_comment, _strip_block_comments_inline
from .utils import clean_text, clean_val, is_valid_ibmi_sysname, sanitize_sysname

# ======================================================================
# 1. KONEKSI AS/400, SOURCE 3-LAYER & LAZY METADATA LOOKUP (PURE-RAM)
# ======================================================================
class AS400ConnectionLost(Exception):
    pass


def _check_conn_error(exc):
    if isinstance(exc, AS400ConnectionLost):
        raise exc
    sqlstate = ""
    if getattr(exc, "args", None):
        sqlstate = str(exc.args[0]).upper()
        if sqlstate in CONN_ERROR_SQLSTATES:
            raise AS400ConnectionLost(str(exc)) from exc
    msg = str(exc).upper()
    if any(k in msg for k in (
        "COMMUNICATION LINK FAILURE", "CONNECTION IS CLOSED",
        "NOT CONNECTED", "SOCKET", "TIMEOUT EXPIRED",
        "CONNECTION RESET", "BROKEN PIPE", "CWBCO", "CWBSY",
    )):
        raise AS400ConnectionLost(str(exc)) from exc


def _close_cursor_silent(cursor):
    if cursor is not None and hasattr(cursor, "close"):
        try:
            cursor.close()
        except Exception:
            pass


def is_connection_alive(conn):
    if conn is None:
        return False
    cur = None
    try:
        cur = conn.cursor()
        cur.execute("SELECT 1 FROM SYSIBM.SYSDUMMY1")
        cur.fetchone()
        return True
    except Exception:
        return False
    finally:
        _close_cursor_silent(cur)


def load_job_libl(conn):
    libl = []
    if conn is None:
        return libl
    cur = None
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT SCHEMA_NAME FROM QSYS2.LIBRARY_LIST_INFO "
            "WHERE TYPE IN ('CURRENT', 'USER') ORDER BY ORDINAL_POSITION"
        )
        for r in cur.fetchall():
            lb = sanitize_sysname(r[0])
            if lb and lb not in libl:
                libl.append(lb)
    except Exception as e:
        _check_conn_error(e)
    finally:
        _close_cursor_silent(cur)
    return libl


def detect_ibmi_odbc_drivers():
    if not HAS_PYODBC:
        return []
    installed = pyodbc.drivers()
    is_64bit = (struct.calcsize("P") * 8) == 64

    if is_64bit:
        priority_order = [
            "IBM i Access ODBC Driver 64-bit",
            "IBM i Access ODBC Driver",
            "iSeries Access ODBC Driver",
            "Client Access ODBC Driver (32-bit)",
        ]
    else:
        priority_order = [
            "Client Access ODBC Driver (32-bit)",
            "IBM i Access ODBC Driver",
            "iSeries Access ODBC Driver",
            "IBM i Access ODBC Driver 64-bit",
        ]

    found = []
    for p in priority_order:
        for drv in installed:
            if drv.lower() == p.lower() and drv not in found:
                found.append(drv)
    for drv in installed:
        dl = drv.lower()
        if any(k in dl for k in ("ibm i", "iseries", "client access", "as/400", "as400")) and drv not in found:
            found.append(drv)
    return found


def connect_as400_for_session(session, system_ip, user_id, password):
    if not HAS_PYODBC:
        return False, "Modul 'pyodbc' belum terpasang di laptop server. Jalankan: pip install pyodbc", {}

    system_ip = (system_ip or "").strip()
    user_id = (user_id or "").strip()
    password = password or ""
    if not system_ip or not user_id:
        return False, "IP/Host dan User ID wajib diisi.", {}

    drivers = detect_ibmi_odbc_drivers()
    if not drivers:
        drivers = [
            "IBM i Access ODBC Driver 64-bit",
            "IBM i Access ODBC Driver",
            "Client Access ODBC Driver (32-bit)",
            "iSeries Access ODBC Driver",
        ]

    def _odbc_esc(val):
        return str(val).replace("}", "}}")

    session.close_and_clear()
    last_err = None
    for idx, drv in enumerate(drivers):
        conn_str = (
            f"DRIVER={{{drv}}};"
            f"SYSTEM={{{_odbc_esc(system_ip)}}};"
            f"UID={{{_odbc_esc(user_id)}}};"
            f"PWD={{{_odbc_esc(password)}}};"
            "Naming=0;CMT=0;TRANSLATE=1;BLOCKFETCH=1;BLOCKSIZE=512;LAZYCLOSE=1;PREFETCH=1;"
        )
        conn = None
        try:
            conn = pyodbc.connect(conn_str, timeout=20, autocommit=True)
            try:
                conn.timeout = 30
            except Exception:
                pass
            libl = load_job_libl(conn)
            session.set_connection(conn, host=system_ip, user=user_id.upper(), driver=drv, libl=libl)
            _log_server(f"[LOGIN]  Klien {session.client_ip} -> AS/400 {system_ip} (User: {user_id.upper()})")
            return True, f"Terhubung ke AS/400 ({system_ip}) menggunakan {drv}.", session.snapshot_conn_info()
        except Exception as e:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            last_err = e
            sqlstate = str(e.args[0]).upper() if getattr(e, "args", None) else ""
            if sqlstate in DRIVER_RETRY_SQLSTATES and idx + 1 < len(drivers):
                continue
            break

    return False, f"Gagal terhubung ke AS/400: {last_err}", {}


def safe_qcmdexc(cursor, cmd_string):
    try:
        cursor.execute("CALL QSYS2.QCMDEXC(?)", (cmd_string,))
        return
    except TypeError:
        # Mock cursor di unit test yang hanya menerima 1 argumen sql
        cursor.execute(f"CALL QSYS2.QCMDEXC('{cmd_string.replace(chr(39), chr(39) * 2)}')")
        return
    except Exception as e1:
        _check_conn_error(e1)
        try:
            cursor.execute("CALL QSYS.QCMDEXC(?, CAST(? AS DECIMAL(15,5)))", (cmd_string, len(cmd_string)))
            return
        except TypeError:
            cursor.execute(f"CALL QSYS2.QCMDEXC('{cmd_string.replace(chr(39), chr(39) * 2)}')")
            return
        except Exception:
            raise e1


def drop_qtemp_object_silent(cursor, obj_sql_or_file, is_alias=False):
    try:
        if is_alias:
            cursor.execute(f"DROP ALIAS {obj_sql_or_file}")
        else:
            safe_qcmdexc(cursor, f"DLTF FILE({obj_sql_or_file})")
    except Exception:
        pass



_OBJ_STAT_CACHE = OrderedDict()
_OBJ_STAT_CACHE_MAX = 2000
_OBJ_STAT_MISS_TTL = 120.0
_OBJ_STAT_LOCK = threading.RLock()
_ARCAD_GENERATED_SCHEMA_SQL = (
    "AND SYSTEM_TABLE_SCHEMA NOT LIKE 'EQ1A%' "
    "AND SYSTEM_TABLE_SCHEMA NOT LIKE 'GT1A%' "
    "AND SYSTEM_TABLE_SCHEMA NOT LIKE 'EQ10%' "
    "AND SYSTEM_TABLE_SCHEMA NOT LIKE 'GT10%' "
    "AND SYSTEM_TABLE_SCHEMA NOT LIKE 'ARRP%' "
    "AND SYSTEM_TABLE_SCHEMA NOT LIKE '%.'"
)


def _evict_obj_stat_cache(host_key, obj_name):
    on = sanitize_sysname(obj_name)
    hk = clean_val(host_key) if host_key else ""
    with _OBJ_STAT_LOCK:
        for ck in list(_OBJ_STAT_CACHE.keys()):
            if ck[2] == on and (not hk or clean_val(ck[0]) == hk):
                _OBJ_STAT_CACHE.pop(ck, None)


def _put_obj_stat_cache(ck, val):
    with _OBJ_STAT_LOCK:
        _OBJ_STAT_CACHE[ck] = val
        _OBJ_STAT_CACHE.move_to_end(ck)
        while len(_OBJ_STAT_CACHE) > _OBJ_STAT_CACHE_MAX:
            _OBJ_STAT_CACHE.popitem(last=False)


def quick_lookup_object_statistics(conn, obj_name, scope_libs, obj_type="*ALL", explicit_lib="", job_libl=None, host_key=""):
    """
    v9.0: Quick lookup QSYS2.OBJECT_STATISTICS terbatch (VALUES + CROSS JOIN) dengan LRU cache & negative cache,
    untuk deskripsi objek asli (OBJTEXT), atribut (OBJATTRIBUTE), dan resolusi TGT LIB akurat.
    """
    on = sanitize_sysname(obj_name)
    exp_lb = sanitize_sysname(explicit_lib) if (explicit_lib and not str(explicit_lib).startswith("*")) else ""
    otype = clean_val(obj_type) or "*ALL"
    if not otype.startswith("*"):
        otype = "*" + otype
    if otype not in ("*ALL", "*PGM", "*SRVPGM", "*FILE", "*DTAARA", "*CMD", "*MODULE"):
        otype = "*ALL"

    if not on:
        return {"lib": exp_lb or "*LIBL", "name": clean_val(obj_name), "type": otype, "attr": "", "text": ""}

    search_libs = []
    if exp_lb:
        search_libs.append(exp_lb)
    for lb in (scope_libs or []):
        lbs = sanitize_sysname(lb)
        if lbs and lbs not in search_libs:
            search_libs.append(lbs)
    for lb in (job_libl or []):
        lbs = sanitize_sysname(lb)
        if lbs and lbs not in search_libs:
            search_libs.append(lbs)

    hk_norm = clean_val(host_key) or "__LOCAL__"
    now_ts = time.time()
    with _OBJ_STAT_LOCK:
        for lb in search_libs:
            ck = (hk_norm, lb, on, otype)
            if ck in _OBJ_STAT_CACHE:
                ent = _OBJ_STAT_CACHE[ck]
                if ent.get("_miss_ts"):
                    if (now_ts - ent["_miss_ts"]) < _OBJ_STAT_MISS_TTL:
                        continue
                    _OBJ_STAT_CACHE.pop(ck, None)
                    continue
                _OBJ_STAT_CACHE.move_to_end(ck)
                return {k: v for k, v in ent.items() if k != "_miss_ts"}
        if not exp_lb and search_libs:
            miss_all_ck = (hk_norm, "__SCOPE_MISS__", on, f"{otype}:{','.join(search_libs)}")
            m_ent = _OBJ_STAT_CACHE.get(miss_all_ck)
            if m_ent and (now_ts - m_ent.get("_miss_ts", 0)) < _OBJ_STAT_MISS_TTL:
                from .relasi import get_scoped_desc_rel
                cached_desc = get_scoped_desc_rel(exp_lb, on, search_libs, obj_type="" if otype == "*ALL" else otype)
                return {"lib": "*LIBL", "name": on, "type": otype, "attr": "", "text": cached_desc}

    from .relasi import OBJ_HOME_LIBS, _REL_INDEX_LOCK, get_scoped_desc_rel
    cached_desc = get_scoped_desc_rel(exp_lb, on, search_libs, obj_type="" if otype == "*ALL" else otype)
    if conn is None:
        home_lb = exp_lb
        if not home_lb:
            with _REL_INDEX_LOCK:
                homes = OBJ_HOME_LIBS.get(on, [])
                home_lb = next((lb for lb in search_libs if lb in homes), "")
        return {"lib": home_lb or "*LIBL", "name": on, "type": otype, "attr": "", "text": cached_desc}

    schemas_to_try = list(search_libs) if search_libs else ["*LIBL"]
    if not exp_lb and "*LIBL" not in schemas_to_try:
        schemas_to_try.append("*LIBL")

    cursor = conn.cursor()
    try:
        # Batch lookup bila >1 library untuk menekan jumlah round-trip ODBC pada koneksi pyodbc riil
        is_real_odbc = HAS_PYODBC and isinstance(conn, pyodbc.Connection)
        if is_real_odbc and len(schemas_to_try) > 1:
            try:
                vals_sql = ", ".join(f"({idx}, '{sc}')" for idx, sc in enumerate(schemas_to_try))
                cursor.execute(
                    "SELECT V.ORD, X.OBJLONGSCHEMA, X.OBJNAME, X.OBJTYPE, X.OBJATTRIBUTE, X.OBJTEXT "
                    f"FROM (VALUES {vals_sql}) AS V(ORD, LIB) "
                    f"CROSS JOIN TABLE(QSYS2.OBJECT_STATISTICS(V.LIB, '{otype}', '{on}')) AS X "
                    "ORDER BY V.ORD FETCH FIRST 1 ROWS ONLY"
                )
                row = cursor.fetchone()
                if row:
                    res = {
                        "lib": clean_val(row[1]) or (schemas_to_try[int(row[0])] if schemas_to_try[int(row[0])] != "*LIBL" else exp_lb or "*LIBL"),
                        "name": clean_val(row[2]) or on,
                        "type": clean_val(row[3]) or otype,
                        "attr": clean_val(row[4]),
                        "text": clean_text(row[5]).strip(),
                    }
                    _put_obj_stat_cache((hk_norm, res["lib"], on, otype), res)
                    return dict(res)
                # Batch berhasil dan benar-benar tidak ada -> negative cache
                if not exp_lb and search_libs:
                    _put_obj_stat_cache((hk_norm, "__SCOPE_MISS__", on, f"{otype}:{','.join(search_libs)}"), {"_miss_ts": now_ts})
                return {"lib": exp_lb or "*LIBL", "name": on, "type": otype, "attr": "", "text": cached_desc}
            except Exception as e_b:
                _check_conn_error(e_b)

        for sc in schemas_to_try:
            try:
                cursor.execute(
                    "SELECT OBJLONGSCHEMA, OBJNAME, OBJTYPE, OBJATTRIBUTE, OBJTEXT "
                    f"FROM TABLE(QSYS2.OBJECT_STATISTICS('{sc}', '{otype}', '{on}')) AS X "
                    "FETCH FIRST 1 ROWS ONLY"
                )
                row = cursor.fetchone()
                if row:
                    res = {
                        "lib": clean_val(row[0]) or (sc if sc != "*LIBL" else exp_lb or "*LIBL"),
                        "name": clean_val(row[1]) or on,
                        "type": clean_val(row[2]) or otype,
                        "attr": clean_val(row[3]),
                        "text": clean_text(row[4]).strip(),
                    }
                    _put_obj_stat_cache((hk_norm, res["lib"], on, otype), res)
                    if sc != "*LIBL":
                        _put_obj_stat_cache((hk_norm, sc, on, otype), res)
                    return dict(res)
            except Exception as e:
                _check_conn_error(e)
                sqlst = str(e.args[0]).upper() if getattr(e, "args", None) else ""
                if sqlst in ("42703", "42S22") or "SQL0206" in str(e).upper():
                    try:
                        cursor.execute(
                            "SELECT OBJLONGSCHEMA, OBJNAME, OBJTYPE, OBJATTRIBUTE, '' "
                            f"FROM TABLE(QSYS2.OBJECT_STATISTICS('{sc}', '{otype}', '{on}')) AS X "
                            "FETCH FIRST 1 ROWS ONLY"
                        )
                        row = cursor.fetchone()
                        if row:
                            res = {
                                "lib": clean_val(row[0]) or (sc if sc != "*LIBL" else exp_lb or "*LIBL"),
                                "name": clean_val(row[1]) or on,
                                "type": clean_val(row[2]) or otype,
                                "attr": clean_val(row[3]),
                                "text": cached_desc,
                            }
                            _put_obj_stat_cache((hk_norm, res["lib"], on, otype), res)
                            return dict(res)
                    except Exception as e2:
                        _check_conn_error(e2)
    finally:
        _close_cursor_silent(cursor)

    if exp_lb:
        _put_obj_stat_cache((hk_norm, exp_lb, on, otype), {"_miss_ts": now_ts})
    elif search_libs:
        _put_obj_stat_cache((hk_norm, "__SCOPE_MISS__", on, f"{otype}:{','.join(search_libs)}"), {"_miss_ts": now_ts})
    return {"lib": exp_lb or "*LIBL", "name": on, "type": otype, "attr": "", "text": cached_desc}


_SRC_PF_PRIORITY = {
    "QRPGLESRC": 0, "ARRPGLESRC": 1, "EQGENLESRC": 2, "QRPGSRC": 3, "SKRPGSRC": 4,
    "QCLLESRC": 5, "QCLSRC": 6, "ARCLSRC": 7, "ARCLSRC2": 8, "SKCLSRC": 9, "RPCLSRC": 10,
    "QSQLSRC": 12, "ARSQLSRC": 13, "QCPYLESRC": 20, "EQCPYLESRC": 21, "RPCPYSRC": 22,
    "QDDSSRC": 30, "QCMDSRC": 32, "QSRVSRC": 34, "QTXTSRC": 40,
}


def _get_scope_source_pfs(cursor, libs, ram_cache):
    """Cache daftar Source PF (FILE_TYPE='S') di scope agar query SYSPARTITIONSTAT tidak memindai tabel data."""
    valid_libs = tuple(sorted(set(lb for lb in libs if lb)))
    if not valid_libs:
        return {}
    ck = ("SRCPFS", valid_libs)
    cached = ram_cache.get(ck)
    if cached is not None:
        return cached
    in_libs = ", ".join(f"'{lb}'" for lb in valid_libs)
    out = defaultdict(list)
    try:
        cursor.execute(
            "SELECT SYSTEM_TABLE_SCHEMA, SYSTEM_TABLE_NAME FROM QSYS2.SYSTABLES "
            f"WHERE FILE_TYPE = 'S' AND SYSTEM_TABLE_SCHEMA IN ({in_libs})"
        )
        rows = cursor.fetchall()
        for r in rows:
            sc = sanitize_sysname(r[0])
            sf = sanitize_sysname(r[1])
            if sc and sf and sf not in out[sc]:
                out[sc].append(sf)
        if out:
            ram_cache[ck] = dict(out)
    except Exception as e:
        _check_conn_error(e)
    return dict(out)


def fetch_source_to_ram(conn, src_lib, src_file, src_mbr, ram_cache):
    sl = sanitize_sysname(src_lib)
    sf = sanitize_sysname(src_file)
    sm = sanitize_sysname(src_mbr)
    if not (sl and sf and sm):
        return None, ""

    cache_key = ("SRC", sl, sf, sm)
    if cache_key in ram_cache:
        return ram_cache[cache_key], f"{sl}/{sf}({sm})"

    cursor = conn.cursor()
    try:
        cursor.execute(f'CREATE OR REPLACE ALIAS QTEMP.TMP_CLNSRC FOR "{sl}"."{sf}"("{sm}")')
        try:
            cursor.execute("SELECT SRCSEQ, SRCDTA FROM QTEMP.TMP_CLNSRC ORDER BY RRN(QTEMP.TMP_CLNSRC)")
            rows = cursor.fetchall()
            cols = [c[0].upper() for c in (cursor.description or [("SRCSEQ",), ("SRCDTA",)])]
        except Exception as e_ord:
            _check_conn_error(e_ord)
            cursor.execute("SELECT * FROM QTEMP.TMP_CLNSRC")
            cols = [c[0].upper() for c in (cursor.description or [])]
            rows = cursor.fetchall()
    except Exception as e:
        _check_conn_error(e)
        return None, ""
    finally:
        drop_qtemp_object_silent(cursor, "QTEMP.TMP_CLNSRC", is_alias=True)
        _close_cursor_silent(cursor)

    idx_seq = cols.index("SRCSEQ") if "SRCSEQ" in cols else 0
    idx_dta = cols.index("SRCDTA") if "SRCDTA" in cols else (len(cols) - 1)

    parsed_lines = []
    for r in rows:
        try:
            seq_str = f"{float(r[idx_seq]):07.2f}" if r[idx_seq] is not None else "0000.00"
        except Exception:
            seq_str = "0000.00"
        dta = clean_text(r[idx_dta]) if r[idx_dta] is not None else ""
        parsed_lines.append((seq_str, dta))

    ram_cache[cache_key] = parsed_lines
    return parsed_lines, f"{sl}/{sf}({sm})"


def download_source_3layer_ram(conn, obj_name, scope_libs, ram_cache, explicit_lib=""):
    on = sanitize_sysname(obj_name)
    exp_lb = sanitize_sysname(explicit_lib) if explicit_lib else ""
    if not on or (explicit_lib and not exp_lb):
        return None, "", ""

    valid_scope = [lb for lb in scope_libs if is_valid_ibmi_sysname(lb)]
    search_libs = [exp_lb] if exp_lb else list(valid_scope)
    if not search_libs:
        return None, "", ""

    loc_cache_key = ("SRCLOC", tuple(search_libs), on)
    miss_cache_key = ("SRC_MISS", tuple(search_libs), on)
    miss_ts = ram_cache.get(miss_cache_key)
    if isinstance(miss_ts, (int, float)) and (time.time() - miss_ts) < 10:
        return None, "", ""
    cached_loc = ram_cache.get(loc_cache_key)
    if cached_loc is not None:
        c_plb, c_sl, c_sf, c_sm = cached_loc
        src_hit = ram_cache.get(("SRC", c_sl, c_sf, c_sm))
        if src_hit is not None:
            return src_hit, f"{c_plb}/{on}", f"{c_sl}/{c_sf}({c_sm})"

    cursor = conn.cursor()
    candidates = []
    seen = set()

    def add_cand(prog_lb, sl, sf, sm, prio=(0, 0)):
        pl_s = sanitize_sysname(prog_lb) if prog_lb else ""
        sl_s, sf_s, sm_s = sanitize_sysname(sl), sanitize_sysname(sf), sanitize_sysname(sm)
        if sl_s and sf_s and sm_s and (sl_s, sf_s, sm_s) not in seen:
            seen.add((sl_s, sf_s, sm_s))
            candidates.append((prio, pl_s or sl_s, sl_s, sf_s, sm_s))

    try:
        in_clause = ", ".join(f"'{lb}'" for lb in search_libs)
        try:
            try:
                cursor.execute(
                    "SELECT PROGRAM_LIBRARY, SOURCE_FILE_LIBRARY, SOURCE_FILE, SOURCE_FILE_MEMBER, OBJECT_TYPE, BOUND_MODULE "
                    f"FROM QSYS2.BOUND_MODULE_INFO WHERE PROGRAM_NAME = '{on}' AND PROGRAM_LIBRARY IN ({in_clause})"
                )
            except Exception as e_ext:
                _check_conn_error(e_ext)
                cursor.execute(
                    "SELECT PROGRAM_LIBRARY, SOURCE_FILE_LIBRARY, SOURCE_FILE, SOURCE_FILE_MEMBER "
                    f"FROM QSYS2.BOUND_MODULE_INFO WHERE PROGRAM_NAME = '{on}' AND PROGRAM_LIBRARY IN ({in_clause})"
                )
            l1 = cursor.fetchall()
            l1_ranked = []
            for r in l1:
                pl_v = clean_val(r[0])
                lib_idx = search_libs.index(pl_v) if pl_v in search_libs else 999
                otype_v = clean_val(r[4]) if len(r) > 4 else "*PGM"
                mod_v = clean_val(r[5]) if len(r) > 5 else on
                mbr_v = clean_val(r[3])
                sf_v = clean_val(r[2])
                l1_ranked.append((
                    (lib_idx, 0 if otype_v == "*PGM" else 1, 0 if mod_v == on else 1, 0 if mbr_v == on else 1, _SRC_PF_PRIORITY.get(sf_v, 15)),
                    r
                ))
            l1_ranked.sort(key=lambda x: x[0])
            for prio, r in l1_ranked:
                add_cand(r[0], r[1], r[2], r[3], prio)
        except Exception as e:
            _check_conn_error(e)

        if not candidates:
            objtp_prio = {"*PGM": 0, "*SRVPGM": 1, "*MODULE": 2, "*CMD": 3, "*FILE": 4}
            is_real_odbc = HAS_PYODBC and isinstance(conn, pyodbc.Connection)
            objstat_authoritative = False
            dspobjd_libs = list(search_libs)
            found_obj_libs = []
            os_ranked = []

            # Pre-check cepat QSYS2.OBJECT_STATISTICS (batch / per-lib) untuk menangkap *FILE (PF/LF) & *PGM/*SRVPGM
            # sekaligus menghindari DSPOBJD berulang pada library yang tidak memiliki objek tersebut.
            if len(search_libs) > 1 and is_real_odbc:
                try:
                    vals_sql = ", ".join(f"({idx}, '{sc}')" for idx, sc in enumerate(search_libs))
                    try:
                        cursor.execute(
                            "SELECT V.ORD, X.OBJLONGSCHEMA, X.OBJTYPE, X.SOURCE_FILE_LIBRARY, X.SOURCE_FILE_NAME, X.SOURCE_FILE_MEMBER "
                            f"FROM (VALUES {vals_sql}) AS V(ORD, LIB) "
                            f"CROSS JOIN TABLE(QSYS2.OBJECT_STATISTICS(V.LIB, '*ALL', '{on}')) AS X "
                            "ORDER BY V.ORD"
                        )
                    except Exception as e_os1:
                        _check_conn_error(e_os1)
                        cursor.execute(
                            "SELECT V.ORD, X.OBJLONGSCHEMA, X.OBJTYPE "
                            f"FROM (VALUES {vals_sql}) AS V(ORD, LIB) "
                            f"CROSS JOIN TABLE(QSYS2.OBJECT_STATISTICS(V.LIB, '*ALL', '{on}')) AS X "
                            "ORDER BY V.ORD"
                        )
                    os_rows = cursor.fetchall()
                    objstat_authoritative = True
                    for r in os_rows:
                        try:
                            lib_idx = int(r[0]) if r[0] is not None else 999
                        except Exception:
                            lib_idx = 999
                        pl_v = clean_val(r[1]) if len(r) > 1 else ""
                        if not pl_v and 0 <= lib_idx < len(search_libs):
                            pl_v = search_libs[lib_idx]
                        otp = clean_val(r[2]) if len(r) > 2 else "*PGM"
                        sl_v = sanitize_sysname(r[3]) if len(r) > 3 else ""
                        sf_v = sanitize_sysname(r[4]) if len(r) > 4 else ""
                        sm_v = sanitize_sysname(r[5]) if len(r) > 5 else ""
                        if sl_v and sf_v and sm_v:
                            os_ranked.append((
                                (lib_idx, objtp_prio.get(otp, 5), _SRC_PF_PRIORITY.get(sf_v, 15)),
                                (pl_v, sl_v, sf_v, sm_v),
                            ))
                        elif pl_v and pl_v not in found_obj_libs:
                            found_obj_libs.append(pl_v)
                except Exception as e_osb:
                    _check_conn_error(e_osb)
                    objstat_authoritative = False

            if not objstat_authoritative:
                all_libs_ok = True
                for lib_idx, lb in enumerate(search_libs):
                    try:
                        try:
                            cursor.execute(
                                "SELECT OBJLONGSCHEMA, OBJTYPE, SOURCE_FILE_LIBRARY, SOURCE_FILE_NAME, SOURCE_FILE_MEMBER "
                                f"FROM TABLE(QSYS2.OBJECT_STATISTICS('{lb}', '*ALL', '{on}')) AS X"
                            )
                        except Exception as e_os2:
                            _check_conn_error(e_os2)
                            cursor.execute(
                                "SELECT OBJLONGSCHEMA, OBJTYPE "
                                f"FROM TABLE(QSYS2.OBJECT_STATISTICS('{lb}', '*ALL', '{on}')) AS X"
                            )
                        has_desc = bool(getattr(cursor, "description", None))
                        os_rows = cursor.fetchall()
                        if not (is_real_odbc or has_desc):
                            all_libs_ok = False
                            continue
                        for r in os_rows:
                            pl_v = clean_val(r[0]) if len(r) > 0 else lb
                            otp = clean_val(r[1]) if len(r) > 1 else "*PGM"
                            sl_v = sanitize_sysname(r[2]) if len(r) > 2 else ""
                            sf_v = sanitize_sysname(r[3]) if len(r) > 3 else ""
                            sm_v = sanitize_sysname(r[4]) if len(r) > 4 else ""
                            if sl_v and sf_v and sm_v:
                                os_ranked.append((
                                    (lib_idx, objtp_prio.get(otp, 5), _SRC_PF_PRIORITY.get(sf_v, 15)),
                                    (pl_v or lb, sl_v, sf_v, sm_v),
                                ))
                            elif (pl_v or lb) not in found_obj_libs:
                                found_obj_libs.append(pl_v or lb)
                    except Exception as e_osl:
                        _check_conn_error(e_osl)
                        all_libs_ok = False
                objstat_authoritative = all_libs_ok

            if os_ranked:
                os_ranked.sort(key=lambda x: x[0])
                for prio, (pl_v, sl_v, sf_v, sm_v) in os_ranked:
                    add_cand(pl_v, sl_v, sf_v, sm_v, prio)

            if not candidates:
                if objstat_authoritative:
                    dspobjd_libs = list(found_obj_libs)
                for lb in dspobjd_libs:
                    lib_idx = search_libs.index(lb) if lb in search_libs else 999
                    try:
                        drop_qtemp_object_silent(cursor, "QTEMP/OBJSRV")
                        safe_qcmdexc(
                            cursor,
                            f"DSPOBJD OBJ({lb}/{on}) OBJTYPE(*ALL) DETAIL(*SERVICE) OUTPUT(*OUTFILE) OUTFILE(QTEMP/OBJSRV)"
                        )
                        try:
                            cursor.execute("SELECT ODSRCL, ODSRCF, ODSRCM, ODOBTP FROM QTEMP.OBJSRV")
                        except Exception as e_o:
                            _check_conn_error(e_o)
                            cursor.execute("SELECT ODSRCL, ODSRCF, ODSRCM FROM QTEMP.OBJSRV")
                        rows_o = cursor.fetchall()
                        rows_o_ranked = []
                        for r in rows_o:
                            otp = clean_val(r[3]) if len(r) > 3 else "*PGM"
                            sf_v = clean_val(r[1])
                            rows_o_ranked.append(((lib_idx, objtp_prio.get(otp, 5), _SRC_PF_PRIORITY.get(sf_v, 15)), r))
                        rows_o_ranked.sort(key=lambda x: x[0])
                        for prio, r in rows_o_ranked:
                            add_cand(lb, r[0], r[1], r[2], prio)
                        if candidates:
                            break
                    except Exception as e:
                        _check_conn_error(e)
                    finally:
                        drop_qtemp_object_silent(cursor, "QTEMP/OBJSRV")

        for _, prog_lb, sl, sf, sm in candidates:
            lines, src_id = fetch_source_to_ram(conn, sl, sf, sm, ram_cache)
            if lines is not None:
                ram_cache[loc_cache_key] = (prog_lb, sl, sf, sm)
                return lines, f"{prog_lb}/{on}", src_id

        # Layer 3: Jika explicit_lib diisi, JANGAN bocor ke valid_scope lain!
        l3_libs = [exp_lb] if exp_lb else list(dict.fromkeys(search_libs + list(valid_scope)))
        in_l3 = ", ".join(f"'{lb}'" for lb in l3_libs)
        src_pfs_map = {}
        if in_l3:
            try:
                src_pfs_map = _get_scope_source_pfs(cursor, l3_libs, ram_cache)
                all_pfs = sorted(set(sf for pfs in src_pfs_map.values() for sf in pfs))
                if all_pfs:
                    in_pfs = ", ".join(f"'{sf}'" for sf in all_pfs)
                    cursor.execute(
                        "SELECT SYSTEM_TABLE_SCHEMA, SYSTEM_TABLE_NAME, SYSTEM_TABLE_MEMBER, SOURCE_TYPE "
                        f"FROM QSYS2.SYSPARTITIONSTAT WHERE TRIM(SYSTEM_TABLE_MEMBER) = '{on}' "
                        f"AND TRIM(SYSTEM_TABLE_SCHEMA) IN ({in_l3}) AND TRIM(SYSTEM_TABLE_NAME) IN ({in_pfs})"
                    )
                else:
                    cursor.execute(
                        "SELECT SYSTEM_TABLE_SCHEMA, SYSTEM_TABLE_NAME, SYSTEM_TABLE_MEMBER, SOURCE_TYPE "
                        f"FROM QSYS2.SYSPARTITIONSTAT WHERE TRIM(SYSTEM_TABLE_MEMBER) = '{on}' "
                        f"AND SOURCE_TYPE IS NOT NULL AND TRIM(SYSTEM_TABLE_SCHEMA) IN ({in_l3})"
                    )
                l3 = cursor.fetchall()
                def _l3_sort_key(r):
                    sc_v = clean_val(r[0])
                    sf_v = clean_val(r[1])
                    st_v = clean_val(r[3]) if len(r) > 3 else ""
                    st_prio = 0 if st_v in ("RPGLE", "SQLRPGLE", "RPG", "RPG38", "CLLE", "CLP") else (1 if not st_v else 2)
                    return (
                        l3_libs.index(sc_v) if sc_v in l3_libs else 999,
                        _SRC_PF_PRIORITY.get(sf_v, 18),
                        st_prio,
                    )
                l3.sort(key=_l3_sort_key)
                for r in l3:
                    lines, src_id = fetch_source_to_ram(conn, r[0], r[1], r[2], ram_cache)
                    if lines is not None:
                        sl3, sf3, sm3 = sanitize_sysname(r[0]), sanitize_sysname(r[1]), sanitize_sysname(r[2])
                        if sl3 and sf3 and sm3:
                            ram_cache[loc_cache_key] = (sl3, sl3, sf3, sm3)
                        return lines, f"{clean_val(r[0])}/{on}", src_id
            except Exception as e:
                _check_conn_error(e)

            # Layer 3B: Direct fallback probe on standard / discovered Source PFs (bypasses slow or restricted SYSPARTITIONSTAT)
            default_std_pfs = ["QRPGLESRC", "QRPGSRC", "QCLSRC", "QCLLESRC", "QDDSSRC", "QSQLSRC", "QCPYLESRC"]
            for lb3 in l3_libs:
                cand_pfs = list(src_pfs_map.get(lb3) or [])
                if not cand_pfs:
                    cand_pfs = list(default_std_pfs)
                else:
                    cand_pfs.sort(key=lambda sf: (_SRC_PF_PRIORITY.get(sf, 18), sf))
                for sf3 in cand_pfs[:12]:
                    lines, src_id = fetch_source_to_ram(conn, lb3, sf3, on, ram_cache)
                    if lines:
                        ram_cache[loc_cache_key] = (lb3, lb3, sf3, on)
                        return lines, f"{lb3}/{on}", src_id
    finally:
        _close_cursor_silent(cursor)

    ram_cache[miss_cache_key] = time.time()
    return None, "", ""


def _parse_copy_directive(line_up):
    line_clean, _ = _split_inline_comment(line_up or "")
    line_clean, _, _ = _strip_block_comments_inline(line_clean, False)
    m = re.match(r"^\s*/(?:COPY|INCLUDE)\s+(.+)$", line_clean)
    if not m:
        return None
    spec = m.group(1).strip().strip("'\"")
    cl, cf, cm = "", "", ""
    if "," in spec:
        left, right = spec.split(",", 1)
        cm = right.strip().strip("'\"")
        if "/" in left:
            cl, cf = [p.strip().strip("'\"") for p in left.split("/", 1)]
        else:
            cf = left.strip().strip("'\"")
    elif "/" in spec:
        parts = [p.strip().strip("'\"") for p in spec.split("/")]
        if len(parts) == 3:
            cl, cf, cm = parts
        elif len(parts) == 2:
            cf, cm = parts
    else:
        cm = spec
    cm = cm.split()[0] if cm else ""
    return (cl, cf, cm) if cm else None


def fetch_copybook_ram(cl, cf, cm, scope_libs, conn, ram_cache, job_libl=None):
    cl_s = sanitize_sysname(cl) if cl else ""
    cf_s = sanitize_sysname(cf) if cf else ""
    cm_s = sanitize_sysname(cm) if cm else ""
    if not cm_s:
        return None, ""

    valid_scope = [lb for lb in scope_libs if is_valid_ibmi_sysname(lb)]
    valid_job_libl = [lb for lb in (job_libl or []) if is_valid_ibmi_sysname(lb)]
    search_libs = list(dict.fromkeys(([cl_s] if cl_s else []) + valid_scope + valid_job_libl))

    miss_key = ("SRC_MISS", tuple(search_libs), cf_s, cm_s)
    if miss_key in ram_cache:
        return None, ""

    ram_items_snap = list(ram_cache.items())
    for lb in search_libs:
        if cf_s and ("SRC", lb, cf_s, cm_s) in ram_cache:
            return ram_cache[("SRC", lb, cf_s, cm_s)], f"{lb}/{cf_s}({cm_s})"
        for k, klines in ram_items_snap:
            if isinstance(k, tuple) and len(k) == 4 and k[0] == "SRC":
                _, klb, ksf, ksm = k
                if klb == lb and ksm == cm_s and (not cf_s or ksf == cf_s):
                    return klines, f"{klb}/{ksf}({ksm})"

    if conn is None:
        return None, ""

    if cl_s and cf_s:
        lines, src_id = fetch_source_to_ram(conn, cl_s, cf_s, cm_s, ram_cache)
        if lines is not None:
            return lines, src_id

    in_libs = ", ".join(f"'{lb}'" for lb in search_libs if lb)
    cursor = conn.cursor()
    try:
        if in_libs:
            where_sf = f"AND SYSTEM_TABLE_NAME = '{cf_s}'" if cf_s else ""
            # Izinkan SOURCE_TYPE kosong/NULL bila nama Source PF eksplisit (mis. EQCPYLESRC/QCPYLESRC)
            where_st = "" if cf_s else "AND SOURCE_TYPE IS NOT NULL"
            try:
                cursor.execute(
                    "SELECT SYSTEM_TABLE_SCHEMA, SYSTEM_TABLE_NAME, SYSTEM_TABLE_MEMBER "
                    f"FROM QSYS2.SYSPARTITIONSTAT WHERE SYSTEM_TABLE_MEMBER = '{cm_s}' "
                    f"{where_sf} {where_st} AND SYSTEM_TABLE_SCHEMA IN ({in_libs})"
                )
                rows = cursor.fetchall()
                rows.sort(key=lambda r: search_libs.index(clean_val(r[0])) if clean_val(r[0]) in search_libs else 999)
                for row in rows:
                    lines, src_id = fetch_source_to_ram(conn, row[0], row[1], row[2], ram_cache)
                    if lines is not None:
                        return lines, src_id
            except Exception as e:
                _check_conn_error(e)

        # Fallback internal Equation CBS: cari EQCPYLESRC / QCPYLESRC / RPCPYSRC lintas library non-ARCAD
        if not cl_s and cf_s in ("EQCPYLESRC", "QCPYLESRC", "RPCPYSRC", "EQGENLESRC"):
            try:
                cursor.execute(
                    "SELECT SYSTEM_TABLE_SCHEMA, SYSTEM_TABLE_NAME, SYSTEM_TABLE_MEMBER "
                    f"FROM QSYS2.SYSPARTITIONSTAT WHERE SYSTEM_TABLE_MEMBER = '{cm_s}' "
                    f"AND SYSTEM_TABLE_NAME = '{cf_s}' "
                    "AND SYSTEM_TABLE_SCHEMA NOT LIKE 'Q%' "
                    f"{_ARCAD_GENERATED_SCHEMA_SQL} "
                    "FETCH FIRST 15 ROWS ONLY"
                )
                xrows = cursor.fetchall()
                if xrows:
                    env_suffixes = tuple(lb[-3:] for lb in search_libs if len(lb) >= 4)
                    def _cpy_rank(r):
                        sc = clean_val(r[0])
                        if any(sc.endswith(sf) for sf in env_suffixes):
                            return (0, sc)
                        if sc in ("BTPNCOMMON", "BTPNBFQSRC", "BTPN_EQDTA", "KAPBASELIB", "E43BASELIB"):
                            return (1, sc)
                        if sc.startswith("BTPN"):
                            return (2, sc)
                        return (3, sc)
                    xrows.sort(key=_cpy_rank)
                    for row in xrows:
                        lines, src_id = fetch_source_to_ram(conn, row[0], row[1], row[2], ram_cache)
                        if lines is not None:
                            return lines, src_id
            except Exception as e:
                _check_conn_error(e)
    finally:
        _close_cursor_silent(cursor)

    ram_cache[miss_key] = True
    return None, ""


def fetch_pgmref_ram(conn, obj_name, scope_libs, ram_cache, explicit_lib="", job_libl=None):
    """
    Menjalankan DSPPGMREF (100% Read-Only ke QTEMP/TMPREF) 1x per objek program untuk mengambil:
    - Peta file -> Record Format asli (WHFNAM -> WHRFNM) lintas library data.
    - Referensi *PGM (termasuk QSNDDTAQ/QMHSNDPM), *SRVPGM, dan *DTAARA yang tertanam di objek hasil compile IBM i.
    """
    on = sanitize_sysname(obj_name)
    exp_lb = sanitize_sysname(explicit_lib) if explicit_lib else ""
    result = {
        "found": False,
        "pgm_lib": "",
        "files": {},      # fname -> {"lib": str, "formats": [str], "usage": int}
        "programs": [],   # [{"name": str, "lib": str}]
        "srvpgms": [],    # [{"name": str, "lib": str}]
        "dtaaras": [],    # [{"name": str, "lib": str}]
    }
    if not on or conn is None:
        return result

    valid_scope = [lb for lb in (scope_libs or []) if is_valid_ibmi_sysname(lb)]
    valid_job = [lb for lb in (job_libl or []) if is_valid_ibmi_sysname(lb)]
    cache_key = ("PGMREF", tuple(valid_scope), exp_lb, on)
    if cache_key in ram_cache:
        return ram_cache[cache_key]

    search_libs = list(dict.fromkeys(([exp_lb] if exp_lb else []) + valid_scope + ["*LIBL"]))

    cursor = conn.cursor()
    seen_pgms = set()
    seen_srvs = set()
    seen_dtas = set()

    try:
        for lb in search_libs:
            if not lb:
                continue
            try:
                drop_qtemp_object_silent(cursor, "QTEMP/TMPREF")
                safe_qcmdexc(
                    cursor,
                    f"DSPPGMREF PGM({lb}/{on}) OUTPUT(*OUTFILE) OUTFILE(QTEMP/TMPREF) OBJTYPE(*ALL)"
                )
                try:
                    cursor.execute("SELECT WHLIB, WHFNAM, WHLNAM, WHRFNM, WHOTYP, WHFUSG FROM QTEMP.TMPREF")
                except Exception as e_sel:
                    _check_conn_error(e_sel)
                    cursor.execute("SELECT * FROM QTEMP.TMPREF")
                cols = [c[0].upper() for c in (cursor.description or [])]
                rows = cursor.fetchall()
                if not rows or not cols:
                    continue

                i_fnam = cols.index("WHFNAM") if "WHFNAM" in cols else -1
                i_lnam = cols.index("WHLNAM") if "WHLNAM" in cols else -1
                i_rfnm = cols.index("WHRFNM") if "WHRFNM" in cols else -1
                i_otyp = cols.index("WHOTYP") if "WHOTYP" in cols else -1
                i_fusg = cols.index("WHFUSG") if "WHFUSG" in cols else -1
                i_plib = cols.index("WHLIB") if "WHLIB" in cols else -1

                if i_fnam < 0:
                    continue

                result["found"] = True
                if i_plib >= 0 and rows[0][i_plib]:
                    result["pgm_lib"] = clean_val(rows[0][i_plib])
                else:
                    result["pgm_lib"] = "" if lb == "*LIBL" else lb

                for r in rows:
                    fnam = clean_val(r[i_fnam]) if i_fnam >= 0 else ""
                    lnam = clean_val(r[i_lnam]) if i_lnam >= 0 else ""
                    rfnm = clean_val(r[i_rfnm]) if i_rfnm >= 0 else ""
                    otyp = clean_val(r[i_otyp]) if i_otyp >= 0 else "*FILE"
                    try:
                        fusg = int(r[i_fusg]) if (i_fusg >= 0 and r[i_fusg] is not None) else 0
                    except Exception:
                        fusg = 0

                    if not fnam or fnam.startswith("*"):
                        continue

                    if otyp == "*FILE" or (not otyp and rfnm):
                        entry = result["files"].setdefault(fnam, {"lib": "", "formats": [], "usage": 0})
                        if lnam and lnam != "*LIBL" and not entry["lib"]:
                            entry["lib"] = lnam
                        if rfnm and rfnm != "*NONE" and rfnm not in entry["formats"]:
                            entry["formats"].append(rfnm)
                        entry["usage"] |= fusg
                    elif otyp == "*PGM":
                        if fnam != on and fnam not in seen_pgms and not fnam.startswith(IBM_PGM_RUNTIME_PREFIXES):
                            seen_pgms.add(fnam)
                            result["programs"].append({"name": fnam, "lib": lnam or "*LIBL"})
                    elif otyp == "*SRVPGM":
                        if fnam != on and fnam not in seen_srvs and not fnam.startswith(IBM_SRVPGM_RUNTIME_PREFIXES):
                            seen_srvs.add(fnam)
                            result["srvpgms"].append({"name": fnam, "lib": lnam or "*LIBL"})
                    elif otyp == "*DTAARA":
                        if fnam not in seen_dtas:
                            seen_dtas.add(fnam)
                            result["dtaaras"].append({"name": fnam, "lib": lnam or "*LIBL"})
                break
            except Exception as e:
                _check_conn_error(e)
            finally:
                drop_qtemp_object_silent(cursor, "QTEMP/TMPREF")
    finally:
        _close_cursor_silent(cursor)

    ram_cache[cache_key] = result
    return result


def _match_record_format_pattern(file_name, unresolved_io_tokens):
    """
    Lapis 3 Fallback (untuk workfile QTEMP / source belum compile / offline):
    Mencocokkan pola nama Record Format baku RPG terhadap token I/O yang belum terpetakan.
    Hanya mengembalikan hasil jika format kandidat benar-benar muncul di operasi I/O kode aktif.
    """
    fn = (file_name or "").strip().upper()
    if not fn or not unresolved_io_tokens:
        return ""
    candidates = [f"{fn}R", f"R{fn}"]
    if len(fn) > 2 and fn[-2:] in ("PF", "LF", "DF", "DS", "PR", "WF"):
        base = fn[:-2]
        candidates.extend([f"{base}R", f"{base}REC", f"R{base}", f"{base}01R"])
    for cand in candidates:
        if cand in unresolved_io_tokens:
            return cand
    return ""


def lookup_file_metadata_ram(
    conn, file_name, scope_libs, ram_cache, explicit_lib="", job_libl=None,
    pgmref_files=None, need_fields=True
):
    """
    Lazy Lookup Read-Only ke AS/400 (disimpan di RAM sementara) untuk 1 kandidat file PF/LF/DSPF/PRTF:
    1. Menggunakan peta DSPPGMREF (WHFNAM -> WHRFNM) terlebih dahulu bila tersedia.
    2. Jika perlu mencari objek fisik (untuk Record Format atau daftar field Field-Only PF):
       cek QSYS2.SYSTABLES di library scope, lalu fallback lintas library non-ARCAD,
       lalu DSPFD TYPE(*RCDFMT) (baca kolom dinamis) & QSYS2.SYSCOLUMNS / DSPFFD.
    Returns: {"found": bool, "lib": str, "formats": [str], "fields": [str], "source": str, "note": str}
    """
    fn = sanitize_sysname(file_name)
    exp_lb = sanitize_sysname(explicit_lib) if explicit_lib else ""
    if not fn:
        return {"found": False, "lib": "", "formats": [], "fields": [], "source": "", "note": "Nama file tidak valid"}

    valid_scope = [lb for lb in (scope_libs or []) if is_valid_ibmi_sysname(lb)]
    valid_job = [lb for lb in (job_libl or []) if is_valid_ibmi_sysname(lb)]
    scope_key = tuple(valid_scope)

    cache_key = ("FILEMETA_V5", scope_key, exp_lb, fn, bool(need_fields))
    if cache_key in ram_cache:
        return ram_cache[cache_key]
    if not need_fields:
        full_key = ("FILEMETA_V5", scope_key, exp_lb, fn, True)
        if full_key in ram_cache:
            return ram_cache[full_key]

    result = {"found": False, "lib": "", "formats": [], "fields": [], "source": "", "note": ""}

    # Langkah 0: Cek hasil DSPPGMREF (langsung dapat Record Format & library referensi!)
    pr_entry = (pgmref_files or {}).get(fn)
    if pr_entry:
        if pr_entry.get("formats"):
            result["found"] = True
            result["formats"] = list(pr_entry["formats"])
            result["source"] = "DSPPGMREF"
        if pr_entry.get("lib") and pr_entry["lib"] != "*LIBL":
            result["lib"] = sanitize_sysname(pr_entry["lib"])
        if result["found"] and not need_fields:
            ram_cache[cache_key] = result
            return result

    if conn is None:
        if not result["found"]:
            result["note"] = "Mode offline / tanpa koneksi ODBC AS/400"
        ram_cache[cache_key] = result
        return result

    pref_libs = []
    if exp_lb:
        pref_libs.append(exp_lb)
    if result["lib"] and result["lib"] not in pref_libs:
        pref_libs.append(result["lib"])
    search_libs = list(dict.fromkeys(pref_libs + valid_scope + valid_job))

    cursor = conn.cursor()
    found_lib = result["lib"]

    try:
        # Langkah A1: Cari di library scope/libl via SYSTABLES
        in_libs = ", ".join(f"'{lb}'" for lb in search_libs if lb)
        if not found_lib and in_libs:
            try:
                cursor.execute(
                    "SELECT SYSTEM_TABLE_SCHEMA FROM QSYS2.SYSTABLES "
                    f"WHERE SYSTEM_TABLE_NAME = '{fn}' AND SYSTEM_TABLE_SCHEMA IN ({in_libs})"
                )
                t_rows = cursor.fetchall()
                t_libs = [sanitize_sysname(r[0]) for r in t_rows if sanitize_sysname(r[0])]
                t_libs.sort(key=lambda lb: search_libs.index(lb) if lb in search_libs else 999)
                if t_libs:
                    found_lib = t_libs[0]
            except Exception as e:
                _check_conn_error(e)

        # Langkah A2: Fallback lintas library non-sistem & non-ARCAD (untuk PF/LF di library data terpisah)
        if not found_lib:
            try:
                cursor.execute(
                    "SELECT SYSTEM_TABLE_SCHEMA FROM QSYS2.SYSTABLES "
                    f"WHERE SYSTEM_TABLE_NAME = '{fn}' "
                    "AND SYSTEM_TABLE_SCHEMA NOT LIKE 'Q%' "
                    "AND SYSTEM_TABLE_SCHEMA NOT IN ('SYSIBM', 'SYSIBMADM', 'SYSPROC', 'SYSTOOLS') "
                    f"{_ARCAD_GENERATED_SCHEMA_SQL} "
                    "FETCH FIRST 20 ROWS ONLY"
                )
                x_rows = cursor.fetchall()
                x_libs = [sanitize_sysname(r[0]) for r in x_rows if sanitize_sysname(r[0])]
                if x_libs:
                    env_sufs = tuple(lb[-3:] for lb in search_libs if len(lb) >= 4)
                    def _data_lib_rank(lb):
                        if any(lb.endswith(sf) for sf in env_sufs):
                            return (0, lb)
                        if lb.startswith(("KFIL", "KEXT", "KWRK", "BTPN")):
                            return (1, lb)
                        return (2, lb)
                    x_libs.sort(key=_data_lib_rank)
                    found_lib = x_libs[0]
            except Exception as e:
                _check_conn_error(e)

        # Langkah B: Tarik Record Format via DSPFD TYPE(*RCDFMT) jika belum punya formats dari DSPPGMREF
        if not result["formats"]:
            if found_lib:
                dspfd_targets = [found_lib]
            elif exp_lb:
                dspfd_targets = [exp_lb]
            else:
                dspfd_targets = ["*LIBL"]
            for lb in dspfd_targets:
                if not lb:
                    continue
                try:
                    drop_qtemp_object_silent(cursor, "QTEMP/TMPFMT")
                    safe_qcmdexc(
                        cursor,
                        f"DSPFD FILE({lb}/{fn}) TYPE(*RCDFMT) OUTPUT(*OUTFILE) OUTFILE(QTEMP/TMPFMT)"
                    )
                    cursor.execute("SELECT * FROM QTEMP.TMPFMT")
                    cols = [c[0].upper() for c in (cursor.description or [])]
                    rows = cursor.fetchall()
                    if "RFNAME" not in cols:
                        continue
                    i_rflib = cols.index("RFLIB") if "RFLIB" in cols else -1
                    i_rfnam = cols.index("RFNAME")
                    fmts = []
                    for r in rows:
                        if not found_lib and i_rflib >= 0 and len(r) > i_rflib:
                            rl = sanitize_sysname(r[i_rflib])
                            if rl:
                                found_lib = rl
                        rf = clean_val(r[i_rfnam]) if len(r) > i_rfnam else ""
                        if rf and rf not in fmts:
                            fmts.append(rf)
                    if fmts:
                        result["found"] = True
                        result["lib"] = found_lib or ("" if lb == "*LIBL" else lb)
                        result["formats"] = fmts
                        result["source"] = "DSPFD"
                        break
                except Exception as e:
                    _check_conn_error(e)
                finally:
                    drop_qtemp_object_silent(cursor, "QTEMP/TMPFMT")

        if found_lib and not result["lib"]:
            result["lib"] = found_lib

        # Langkah C: Tarik daftar field untuk proteksi "Field-Only PF" (hanya jika need_fields=True)
        if need_fields and result["lib"]:
            fields = []
            seen_fields = set()
            try:
                cursor.execute(
                    "SELECT SYSTEM_COLUMN_NAME, COLUMN_NAME FROM QSYS2.SYSCOLUMNS "
                    f"WHERE SYSTEM_TABLE_SCHEMA = '{result['lib']}' AND SYSTEM_TABLE_NAME = '{fn}'"
                )
                for r in cursor.fetchall():
                    for col_v in r:
                        cv = clean_val(col_v)
                        if cv and cv not in seen_fields:
                            seen_fields.add(cv)
                            fields.append(cv)
            except Exception as e:
                _check_conn_error(e)

            if not fields:
                try:
                    drop_qtemp_object_silent(cursor, "QTEMP/TMPFFD")
                    safe_qcmdexc(
                        cursor,
                        f"DSPFFD FILE({result['lib']}/{fn}) OUTPUT(*OUTFILE) OUTFILE(QTEMP/TMPFFD)"
                    )
                    cursor.execute("SELECT WHFLDI FROM QTEMP.TMPFFD")
                    for r in cursor.fetchall():
                        cv = clean_val(r[0])
                        if cv and cv not in seen_fields:
                            seen_fields.add(cv)
                            fields.append(cv)
                except Exception as e:
                    _check_conn_error(e)
                finally:
                    drop_qtemp_object_silent(cursor, "QTEMP/TMPFFD")

            result["fields"] = fields
            if fields:
                result["found"] = True

        # Langkah D: Fallback DDS Source jika objek compiled belum ditemukan
        if not result["found"] and in_libs:
            try:
                cursor.execute(
                    "SELECT SYSTEM_TABLE_SCHEMA, SYSTEM_TABLE_NAME, SYSTEM_TABLE_MEMBER "
                    f"FROM QSYS2.SYSPARTITIONSTAT WHERE SYSTEM_TABLE_MEMBER = '{fn}' "
                    f"AND SOURCE_TYPE IN ('PF', 'LF', 'DSPF', 'PRTF', 'PF38', 'LF38', 'DSPF38', 'PRTF38', 'DDS') AND SYSTEM_TABLE_SCHEMA IN ({in_libs})"
                )
                d_rows = cursor.fetchall()
                d_rows.sort(key=lambda r: search_libs.index(clean_val(r[0])) if clean_val(r[0]) in search_libs else 999)
                if d_rows:
                    dds_lines, _ = fetch_source_to_ram(conn, d_rows[0][0], d_rows[0][1], d_rows[0][2], ram_cache)
                    if dds_lines:
                        fmts = []
                        flds = []
                        for _, dline in dds_lines:
                            if len(dline) >= 7 and dline[6] == "*":
                                continue
                            if len(dline) >= 19 and dline[5].upper() == "A":
                                nm_type = dline[16].upper()
                                nm = dline[18:28].strip().upper()
                                if nm_type == "R" and nm and nm not in fmts:
                                    fmts.append(nm)
                                elif nm_type == " " and nm and nm not in flds:
                                    flds.append(nm)
                        if fmts or flds:
                            result["found"] = True
                            result["lib"] = sanitize_sysname(d_rows[0][0])
                            result["formats"] = fmts
                            result["fields"] = flds
                            result["source"] = "DDS_SOURCE"
            except Exception as e:
                _check_conn_error(e)
    finally:
        _close_cursor_silent(cursor)

    if not result["found"]:
        libs_info = ", ".join(search_libs[:5]) + ("..." if len(search_libs) > 5 else "")
        result["note"] = f"Objek tidak ditemukan di DSPPGMREF, scope ({libs_info}), maupun SYSTABLES lintas library (kemungkinan workfile QTEMP / belum compile)"

    ram_cache[cache_key] = result
    return result


