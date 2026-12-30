"""Multi-User LAN ThreadingHTTPServer, REST API Handler & CLI Entry Point."""

import argparse
import csv
import gzip
import io
import json
import os
import re
import socket
import struct
import sys
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import config
from .analyzer import RPGDeadCodeAnalyzer
from .config import (
    APP_COPYRIGHT,
    APP_TITLE,
    APP_VERSION,
    DEFAULT_IDLE_TIMEOUT,
    DEFAULT_PORT,
    HAS_PYODBC,
    IBMI_IDENT,
    _log_server,
    delete_lib_preset,
    SHARED_SERVER_ANALYSIS_MAX,
    get_app_base_dir,
    get_config_path,
    init_session_logger,
    is_localhost_ip,
    load_app_config,
    save_app_config,
    show_launcher_dialog,
    upsert_lib_preset,
)
from .diff_engine import build_rpg_diff_html, build_rpg_diff_txt, compute_rpg_diff
from .ds_parser import (
    MiniDSParser,
    _safe_csv_cell,
    analyze_payload_integrity,
    build_ds_json_txt,
    build_ds_spec_csv,
    build_ds_spec_txt,
    build_ds_spec_xlsx_bytes,
    preprocess_source_for_ds_ram,
)
from .exporters import (
    build_drawio_xml,
    build_impact_xlsx_bytes,
    build_mermaid_diagram,
    build_process_flow_txt,
)
from .ibmi_odbc import (
    AS400ConnectionLost,
    connect_as400_for_session,
    detect_ibmi_odbc_drivers,
    download_source_3layer_ram,
    fetch_pgmref_ram,
    fetch_source_to_ram,
    is_connection_alive,
    quick_lookup_object_statistics,
)
from .relasi import (
    DBR_CACHE,
    DBR_SCANNED_LIBS,
    REL_APP_TITLE,
    REL_SQLITE_FILENAME,
    VAR_TRACED_PGMS,
    DESC_CACHE,
    DESC_SCANNED_LIBS,
    LIB_META_CACHE,
    REL_SCANNED_LIBS,
    SERVER_SYNC_STATE,
    _REL_INDEX_LOCK,
    _SYNC_LOCK,
    _SYNC_STATE_LOCK,
    _apply_session_fallback_rel,
    _batch_lookup_lf_keys_ram,
    _bg_sync_worker,
    _collect_pf_lf_details_rel,
    analyze_full_impact_local,
    build_multilevel_impact_tree,
    build_rel_report_txt,
    build_rel_xlsx_bytes,
    get_all_cached_libs_sorted,
    get_rel_status_snapshot,
    init_rel_sqlite_db,
    rebuild_all_memory_indexes,
    trace_variable_calls_for_program,
    validate_libraries_against_as400,
)
from .session import (
    SESSION_MGR,
    SHARED_SOURCE_CACHE,
    _reaper_loop,
    detect_lan_ips,
    force_cleanup,
    install_exit_handlers,
)
from .utils import build_export_filename, clean_val, is_valid_ibmi_sysname, sanitize_sysname
from .web_ui import render_web_ui_html

# ======================================================================
# 4. MULTI-USER LAN HTTP SERVER
# ======================================================================
class LANThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = (os.name != "nt")

    def handle_error(self, request, client_address):
        exc_t, exc_v, _ = sys.exc_info()
        if exc_t is not None and issubclass(exc_t, (ConnectionError, TimeoutError, socket.timeout, BrokenPipeError)):
            _log_server(f"[HTTP-ERR] Klien {client_address}: koneksi ditutup/timeout saat memproses respons.")
        else:
            _log_server(f"[HTTP-ERR] Klien {client_address}: {exc_t.__name__ if exc_t else 'Error'}: {exc_v}")


class RPGFlowHTTPHandler(BaseHTTPRequestHandler):
    server_version = "AS400RPGFlowReader/1.0-LAN"
    protocol_version = "HTTP/1.1"
    MAX_JSON_BODY_BYTES = 2 * 1024 * 1024

    def setup(self):
        super().setup()
        try:
            self.request.settimeout(30.0)
        except Exception:
            pass

    def log_message(self, format, *args):
        return

    def _client_ip(self):
        return self.client_address[0] if self.client_address else ""

    def _send_bytes(self, status, body_bytes, content_type, extra_headers=None):
        ct_l = (content_type or "").lower()
        compressible = any(t in ct_l for t in ("text/", "application/json", "application/xml", "javascript", "svg"))
        ae = (self.headers.get("Accept-Encoding") or "").lower()
        out_bytes = body_bytes
        use_gzip = False
        if compressible and len(body_bytes) > 1024 and "gzip" in ae:
            out_bytes = gzip.compress(body_bytes, compresslevel=6)
            use_gzip = True

        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(out_bytes)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if compressible:
            self.send_header("Vary", "Accept-Encoding")
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if out_bytes:
            self.wfile.write(out_bytes)

    def _send_json(self, status, obj):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, raw, "application/json; charset=utf-8")

    def _get_session_or_403(self, fallback_token=""):
        tok = self.headers.get("X-Session-Token", "").strip() or (fallback_token or "").strip()
        sess = SESSION_MGR.get_session(tok)
        req_ip = self._client_ip()
        if sess is None or (sess.client_ip and req_ip and sess.client_ip != req_ip):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "ok": False,
                    "session_expired": True,
                    "error": "Token sesi tidak valid, beda IP, atau sudah kadaluarsa. Silakan muat ulang halaman (F5).",
                },
            )
            return None
        return sess

    def _read_json_dict(self):
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            self.close_connection = True
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Header Content-Length tidak valid."})
            return None
        if length > self.MAX_JSON_BODY_BYTES:
            self.close_connection = True
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error": "Ukuran body JSON melebihi batas 2 MB."})
            return None
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Format JSON tidak valid."})
            return None
        if not isinstance(parsed, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Body JSON harus berupa object JSON."})
            return None
        return parsed

    def _validate_target_tokens(self, tokens):
        for tk in tokens:
            if "/" in tk:
                lb, nm = tk.split("/", 1)
                if not is_valid_ibmi_sysname(lb) or not is_valid_ibmi_sysname(nm):
                    return tk
            elif not is_valid_ibmi_sysname(tk):
                return tk
        return ""

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/":
            cip = self._client_ip()
            sess = None
            cookie_hdr = self.headers.get("Cookie", "")
            if cookie_hdr:
                for part in cookie_hdr.split(";"):
                    kv = part.strip()
                    if kv.startswith("RPGFLOW_SID="):
                        c_tok = kv.split("=", 1)[1].strip()
                        if c_tok:
                            cand = SESSION_MGR.get_session(c_tok)
                            if cand is not None and (not cand.client_ip or not cip or cand.client_ip == cip):
                                sess = cand
                        break
            if sess is None:
                sess = SESSION_MGR.create_session(cip)
            html = render_web_ui_html(
                offline=False,
                session_token=sess.token,
                is_local=sess.is_local,
                client_ip=cip,
            ).encode("utf-8")
            self._send_bytes(
                HTTPStatus.OK,
                html,
                "text/html; charset=utf-8",
                {"Set-Cookie": f"RPGFLOW_SID={sess.token}; Path=/; HttpOnly; SameSite=Lax"},
            )
            return

        sess = self._get_session_or_403()
        if sess is None:
            return

        with sess.track_request():
            if path == "/api/config/presets":
                cfg_cur = load_app_config()
                self._send_json(HTTPStatus.OK, {"ok": True, "presets": cfg_cur.get("lib_presets", [])})
                return

            if path in ("/api/diff/export/html", "/api/diff/export/txt"):
                with sess.lock:
                    diff_data = sess.last_diff
                if not diff_data:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Belum ada hasil RPG Diff untuk diekspor."})
                    return
                is_html = path.endswith("/html")
                fname = build_export_filename(diff_data.get("label_a", "DIFF"), "", "diff", "html" if is_html else "txt")
                out_s = build_rpg_diff_html(diff_data) if is_html else build_rpg_diff_txt(diff_data)
                ctype = "text/html; charset=utf-8" if is_html else "text/plain; charset=utf-8"
                self._send_bytes(HTTPStatus.OK, out_s.encode("utf-8"), ctype, {"Content-Disposition": f'attachment; filename="{fname}"'})
                return

            if path == "/api/rel/libs":
                rel_snap = get_rel_status_snapshot()
                self._send_json(HTTPStatus.OK, {
                    "ok": True,
                    "libs": rel_snap["libs"],
                    "status": rel_snap["status"],
                    "total_rel": rel_snap["total_rel_count"],
                })
                return

            if path == "/api/rel/sync-status":
                with _SYNC_STATE_LOCK:
                    st = dict(SERVER_SYNC_STATE)
                    st["logs"] = list(SERVER_SYNC_STATE["logs"])
                rel_snap = get_rel_status_snapshot()
                self._send_json(HTTPStatus.OK, {
                    "ok": True,
                    "state": st,
                    "libs": rel_snap["libs"],
                    "status": rel_snap["status"],
                    "total_rel": rel_snap["total_rel_count"],
                })
                return

            if path == "/api/ds/catalog":
                with sess.lock:
                    cat_data = sess.get_ds_store().serialize_catalog(include_resolved_specs=True)
                self._send_json(HTTPStatus.OK, {"ok": True, "catalog": cat_data})
                return

            if path == "/api/drivers":
                arch = struct.calcsize("P") * 8
                self._send_json(HTTPStatus.OK, {
                    "ok": True,
                    "has_pyodbc": HAS_PYODBC,
                    "arch": arch,
                    "drivers": detect_ibmi_odbc_drivers(),
                    "connection": sess.snapshot_conn_info(),
                    "is_local": sess.is_local,
                })
                return

            if path in (
                "/api/export/clean",
                "/api/export/marked",
                "/api/export/html",
                "/api/export/impact.xlsx",
                "/api/export/mermaid",
                "/api/export/drawio",
                "/api/export/process.txt",
            ):
                with sess.lock:
                    obj_name = sess.last_analysis["obj_name"] or "RPGSRC"
                    payload = sess.last_analysis["payload"]
                    clean_txt = sess.last_analysis["clean_txt"]
                    clean_txt_hide = sess.last_analysis["clean_txt_hide_unused"]
                    marked_txt = sess.last_analysis["marked_txt"]

                if payload is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Belum ada hasil analisis untuk diunduh."})
                    return

                prog_lbl = (payload.get("meta") or {}).get("program") or obj_name

                if path == "/api/export/clean":
                    use_hide = qs.get("hide_unused", ["0"])[0] == "1"
                    out_txt = clean_txt_hide if (use_hide and clean_txt_hide) else clean_txt
                    tag = "clean_no_unused" if use_hide else "clean"
                    fname = build_export_filename(prog_lbl, "", tag, "txt")
                    self._send_bytes(
                        HTTPStatus.OK,
                        out_txt.encode("utf-8"),
                        "text/plain; charset=utf-8",
                        {"Content-Disposition": f'attachment; filename="{fname}"'},
                    )
                elif path == "/api/export/marked":
                    fname = build_export_filename(prog_lbl, "", "marked", "txt")
                    self._send_bytes(
                        HTTPStatus.OK,
                        marked_txt.encode("utf-8"),
                        "text/plain; charset=utf-8",
                        {"Content-Disposition": f'attachment; filename="{fname}"'},
                    )
                elif path == "/api/export/impact.xlsx":
                    xlsx_bytes = build_impact_xlsx_bytes(payload)
                    fname = build_export_filename(prog_lbl, "", "impact", "xlsx")
                    self._send_bytes(
                        HTTPStatus.OK,
                        xlsx_bytes,
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        {"Content-Disposition": f'attachment; filename="{fname}"'},
                    )
                elif path == "/api/export/process.txt":
                    is_sc = qs.get("compact", ["0"])[0] == "1"
                    exp_raw = qs.get("expanded", [""])[0]
                    exp_keys = [k.strip() for k in exp_raw.split(",") if k.strip()] if exp_raw else []
                    out_p = build_process_flow_txt(payload, super_compact=is_sc, expanded_keys=exp_keys)
                    fname = build_export_filename(prog_lbl, "", "alur_proses", "txt")
                    self._send_bytes(
                        HTTPStatus.OK,
                        out_p.encode("utf-8"),
                        "text/plain; charset=utf-8",
                        {"Content-Disposition": f'attachment; filename="{fname}"'},
                    )
                elif path == "/api/export/mermaid":
                    d_mode = qs.get("mode", ["callgraph"])[0]
                    d_bid = qs.get("block_id", [""])[0]
                    is_sc = qs.get("compact", ["0"])[0] == "1"
                    exp_raw = qs.get("expanded", [""])[0]
                    exp_keys = [k.strip() for k in exp_raw.split(",") if k.strip()] if exp_raw else []
                    mmd = build_mermaid_diagram(payload, mode=d_mode, target_block_id=d_bid, super_compact=is_sc, expanded_keys=exp_keys)
                    blk_nm = ((payload.get("blocks") or {}).get(d_bid) or {}).get("name", "") if (d_mode == "flowchart" and d_bid) else ""
                    tag = f"{d_mode}_{blk_nm}" if blk_nm else d_mode
                    fname = build_export_filename(prog_lbl, "", tag, "mmd")
                    if qs.get("preview", ["0"])[0] == "1":
                        self._send_json(HTTPStatus.OK, {"ok": True, "mermaid": mmd})
                    else:
                        self._send_bytes(
                            HTTPStatus.OK,
                            mmd.encode("utf-8"),
                            "text/plain; charset=utf-8",
                            {"Content-Disposition": f'attachment; filename="{fname}"'},
                        )
                elif path == "/api/export/drawio":
                    d_mode = qs.get("mode", ["callgraph"])[0]
                    d_bid = qs.get("block_id", [""])[0]
                    is_sc = qs.get("compact", ["0"])[0] == "1"
                    exp_raw = qs.get("expanded", [""])[0]
                    exp_keys = [k.strip() for k in exp_raw.split(",") if k.strip()] if exp_raw else []
                    xml_str = build_drawio_xml(payload, mode=d_mode, target_block_id=d_bid, super_compact=is_sc, expanded_keys=exp_keys)
                    blk_nm = ((payload.get("blocks") or {}).get(d_bid) or {}).get("name", "") if (d_mode == "flowchart" and d_bid) else ""
                    tag = f"{d_mode}_{blk_nm}" if blk_nm else d_mode
                    fname = build_export_filename(prog_lbl, "", tag, "drawio")
                    self._send_bytes(
                        HTTPStatus.OK,
                        xml_str.encode("utf-8"),
                        "application/xml; charset=utf-8",
                        {"Content-Disposition": f'attachment; filename="{fname}"'},
                    )
                else:
                    standalone_html = render_web_ui_html(
                        offline=True,
                        payload=payload,
                        clean_txt=clean_txt,
                        clean_txt_hide=clean_txt_hide,
                        marked_txt=marked_txt,
                    )
                    fname = build_export_filename(prog_lbl, "", "viewer", "html")
                    self._send_bytes(
                        HTTPStatus.OK,
                        standalone_html.encode("utf-8"),
                        "text/html; charset=utf-8",
                        {"Content-Disposition": f'attachment; filename="{fname}"'},
                    )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Endpoint tidak ditemukan."})

    def do_DELETE(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        sess = self._get_session_or_403()
        if sess is None:
            return
        with sess.track_request():
            if parsed.path == "/api/config/presets":
                if not sess.is_local:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Hanya Admin (localhost) yang dapat menghapus preset."})
                    return
                pid = qs.get("id", [""])[0]
                presets = delete_lib_preset(pid)
                self._send_json(HTTPStatus.OK, {"ok": True, "presets": presets})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Endpoint tidak ditemukan."})

    def do_POST(self):
        path = urlparse(self.path).path

        if path == "/api/logout":
            body = self._read_json_dict()
            if body is None:
                return
            tok = self.headers.get("X-Session-Token", "").strip() or str(body.get("token") or "").strip()
            sess = SESSION_MGR.get_session(tok)
            req_ip = self._client_ip()
            if sess is None or (sess.client_ip and req_ip and sess.client_ip != req_ip):
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "Sesi sudah ditutup."})
                return
            snap = sess.snapshot_conn_info()
            was_conn = snap.get("connected", False)
            u_info = f"{snap.get('user', '')}@{snap.get('host', '')}" if was_conn else ""
            if body.get("close_session"):
                SESSION_MGR.remove_session(tok)
            else:
                sess.close_and_clear()
            if was_conn:
                _log_server(f"[LOGOUT] Klien {sess.client_ip} ({u_info}) keluar & RAM dibersihkan.")
            self._send_json(HTTPStatus.OK, {"ok": True, "message": "Koneksi ditutup dan RAM sesi dibersihkan."})
            return

        sess = self._get_session_or_403()
        if sess is None:
            return

        with sess.track_request():
            if path == "/api/shutdown":
                if not is_localhost_ip(self._client_ip()):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Hanya laptop server (localhost) yang diizinkan mematikan server."},
                    )
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "Server dimatikan."})
                _log_server("[SHUTDOWN] Permintaan matikan server dari localhost.")
                def _stop():
                    time.sleep(0.15)
                    srv = config.HTTP_SERVER_REF
                    if srv is not None:
                        try:
                            srv.shutdown()
                        except Exception:
                            pass
                threading.Thread(target=_stop, daemon=True).start()
                return

            body = self._read_json_dict()
            if body is None:
                return

            if path == "/api/login":
                with sess.db_lock:
                    ok, msg, info = connect_as400_for_session(
                        sess,
                        body.get("host", ""),
                        body.get("user", ""),
                        body.get("password", ""),
                    )
                if ok:
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": msg, "connection": info})
                else:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": msg})
                return

            if path == "/api/analyze":
                self._handle_analyze(sess, body)
                return

            if path == "/api/cache/clear":
                with sess.lock:
                    user_lbl = sess.conn_info.get("user", "")
                    sess.clear_ram_caches()
                    if sess.ds_store is not None:
                        sess.ds_store.clear_pf_memory()
                    sess.touch()
                _log_server(f"[CACHE]  {sess.client_ip} ({user_lbl}) mengosongkan RAM Cache sesi.")
                self._send_json(HTTPStatus.OK, {"ok": True, "cache_count": 0, "cached_programs": []})
                return

            if path == "/api/ds/load":
                self._handle_ds_load(sess, body)
                return

            if path == "/api/ds/clear":
                with sess.lock:
                    sess.get_ds_store().clear()
                self._send_json(HTTPStatus.OK, {"ok": True, "catalog": []})
                return

            if path == "/api/ds/resolve":
                self._handle_ds_resolve(sess, body)
                return

            if path == "/api/ds/export":
                self._handle_ds_export(sess, body)
                return

            if path == "/api/rel/analyze":
                self._handle_rel_analyze(sess, body)
                return

            if path == "/api/rel/validate":
                self._handle_rel_validate(sess, body)
                return

            if path == "/api/rel/sync":
                self._handle_rel_sync(sess, body)
                return

            if path == "/api/rel/trace-var":
                self._handle_rel_trace_var(sess, body)
                return

            if path == "/api/config/presets":
                if not sess.is_local:
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Hanya Admin (localhost) yang dapat mengubah preset."})
                    return
                try:
                    presets = upsert_lib_preset(body.get("name", ""), body.get("libs") or body.get("libraries") or "")
                    self._send_json(HTTPStatus.OK, {"ok": True, "presets": presets})
                except ValueError as ve:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(ve)})
                return

            if path == "/api/rel/impact-tree":
                self._handle_rel_impact_tree(sess, body)
                return

            if path == "/api/rel/lf-keys":
                self._handle_rel_lf_keys(sess, body)
                return

            if path == "/api/diff/compare":
                self._handle_diff_compare(sess, body)
                return

            if path == "/api/rel/export":
                self._handle_rel_export(sess, body)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Endpoint tidak ditemukan."})

    def _handle_analyze(self, sess, body):
        raw_obj = (body.get("object") or "").strip().upper()
        raw_srcf = (body.get("src_file") or "").strip().upper()
        raw_libs_str = (body.get("libraries") or "").strip().upper()
        force_refresh = bool(body.get("force_refresh", False))
        activate_only = bool(body.get("activate_only", False))
        if not raw_obj:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Nama Object Program wajib diisi."})
            return

        src_file = sanitize_sysname(raw_srcf) if raw_srcf else ""
        if raw_srcf and not src_file:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": f"Nama Source File tidak valid (maks 10 karakter IBM i): '{raw_srcf}'"},
            )
            return

        m_mbr = re.match(rf"^(?:({IBMI_IDENT})/)?({IBMI_IDENT})\(({IBMI_IDENT})\)$", raw_obj)
        if m_mbr:
            exp_lb = m_mbr.group(1) or ""
            src_file = m_mbr.group(2)
            onm = m_mbr.group(3)
        else:
            exp_lb, onm = raw_obj.split("/", 1) if "/" in raw_obj else ("", raw_obj)

        if (exp_lb and not is_valid_ibmi_sysname(exp_lb)) or not is_valid_ibmi_sysname(onm):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": f"Nama objek tidak valid (maks 10 karakter IBM i): '{raw_obj}'"},
            )
            return

        cache_exp_lb = f"{exp_lb}:{src_file}" if src_file else exp_lb
        cached_entry = None
        from_shared = False
        with sess.lock:
            if raw_libs_str:
                parts = [l.strip().upper() for l in raw_libs_str.split(",") if l.strip()]
                invalid = [l for l in parts if not is_valid_ibmi_sysname(l)]
                if invalid:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": f"Nama Library tidak valid: {', '.join(invalid)}"},
                    )
                    return
                scope_libs = list(dict.fromkeys(parts))
            else:
                scope_libs = list(sess.libl_cache)

            if not exp_lb and not scope_libs:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "Masukkan minimal 1 Library atau format LIB/OBJ."},
                )
                return

            host_key = sess.conn_info.get("host", "")
            user_lbl = sess.conn_info.get("user", "")
            job_libl_snap = list(sess.libl_cache)
            if force_refresh:
                sess.evict_cached_analysis(scope_libs, cache_exp_lb, onm)
                if config.SHARED_SOURCE_CACHE_ENABLED:
                    SHARED_SOURCE_CACHE.evict_analysis(host_key, scope_libs, cache_exp_lb, onm)
            else:
                _, cached_entry = sess.get_cached_analysis(scope_libs, cache_exp_lb, onm)
                if cached_entry is None and config.SHARED_SOURCE_CACHE_ENABLED and sess.conn is not None:
                    _, cached_entry = SHARED_SOURCE_CACHE.get_analysis(host_key, scope_libs, cache_exp_lb, onm)
                    from_shared = cached_entry is not None
                if cached_entry is not None and sess.conn is None:
                    cached_entry = None

        if cached_entry is not None:
            active_payload = sess.activate_cached_analysis(cached_entry, from_shared=from_shared)
            with sess.lock:
                c_cnt = len(sess.analysis_cache)
                c_list = sess.list_cached_programs()
            cache_src_lbl = "SHARED-RAM" if from_shared else "RAM-HIT"
            _log_server(
                f"[{cache_src_lbl}] {sess.client_ip} ({user_lbl}) -> {cached_entry['prog_label']} "
                f"({'activate-sync' if activate_only else 'instant reload'} · 0 query AS/400)"
            )
            if activate_only:
                self._send_json(HTTPStatus.OK, {
                    "ok": True,
                    "activated": True,
                    "from_cache": True,
                    "from_shared_cache": from_shared,
                    "program": cached_entry["prog_label"],
                    "cache_count": c_cnt,
                    "cached_programs": c_list,
                })
            else:
                self._send_json(HTTPStatus.OK, {
                    "ok": True,
                    "payload": active_payload,
                    "from_cache": True,
                    "from_shared_cache": from_shared,
                    "cache_count": c_cnt,
                    "cached_programs": c_list,
                })
            return

        if activate_only and not force_refresh:
            self._send_json(HTTPStatus.OK, {"ok": False, "cache_miss": True})
            return

        resp_payload = None
        err_resp = None
        with sess.db_lock:
            with sess.lock:
                conn = sess.conn
                ds_store = sess.get_ds_store()
                ram_cache = SHARED_SOURCE_CACHE.get_raw_proxy(host_key) if config.config.SHARED_SOURCE_CACHE_ENABLED else sess.shared_ram_cache
                sess.ram_cache = ram_cache

            if conn is None or not is_connection_alive(conn):
                sess.close_and_clear()
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {
                        "ok": False,
                        "connection_lost": True,
                        "error": "Koneksi AS/400 terputus atau belum login. Silakan login ulang.",
                    },
                )
                return

            try:
                if src_file:
                    src_lines, plabel, src_id = None, "", ""
                    cand_lbs = [exp_lb] if exp_lb else list(scope_libs)
                    for c_lb in cand_lbs:
                        tmp_lines, tmp_sid = fetch_source_to_ram(conn, c_lb, src_file, onm, ram_cache)
                        if tmp_lines is not None:
                            src_lines, plabel, src_id = tmp_lines, f"{c_lb}/{onm}", tmp_sid
                            break
                    if src_lines is None:
                        err_resp = (
                            HTTPStatus.NOT_FOUND,
                            {"ok": False, "error": f"Member '{onm}' tidak ditemukan pada {src_file} di library {', '.join(cand_lbs)}."},
                        )
                    else:
                        pgmref_data = {}
                        obj_stat = {"text": f"Direct Source ({src_id})", "attr": ""}
                else:
                    src_lines, plabel, src_id = download_source_3layer_ram(
                        conn, onm, scope_libs, ram_cache, explicit_lib=exp_lb
                    )
                    if src_lines is None:
                        err_resp = (HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Source '{raw_obj}' tidak ditemukan pada library scope."})
                    else:
                        pgmref_data = fetch_pgmref_ram(
                            conn, onm, scope_libs, ram_cache, explicit_lib=exp_lb, job_libl=job_libl_snap
                        )
                        pgm_lib_hint = (pgmref_data.get("pgm_lib") if isinstance(pgmref_data, dict) else "") or exp_lb or (plabel.split("/")[0] if "/" in plabel else "")
                        obj_stat = None
                        with _REL_INDEX_LOCK:
                            for cand_lb in ([pgm_lib_hint] if pgm_lib_hint else []) + list(scope_libs):
                                d_ent = DESC_CACHE.get((cand_lb, onm))
                                if isinstance(d_ent, dict) and (d_ent.get("text") or d_ent.get("attr")):
                                    obj_stat = {"text": d_ent.get("text", ""), "attr": d_ent.get("attr", "")}
                                    break
                                elif isinstance(d_ent, str) and d_ent:
                                    obj_stat = {"text": d_ent, "attr": ""}
                                    break
                        if obj_stat is None:
                            _eff_otype = "*PGM" if (isinstance(pgmref_data, dict) and pgmref_data.get("found")) else "*ALL"
                            obj_stat = quick_lookup_object_statistics(
                                conn, onm, scope_libs, obj_type=_eff_otype, explicit_lib=pgm_lib_hint,
                                job_libl=job_libl_snap, host_key=host_key
                            )
                if err_resp is None and src_lines is not None:
                    analyzer = RPGDeadCodeAnalyzer(
                        src_lines,
                        scope_libs=scope_libs,
                        conn=conn,
                        ram_cache=ram_cache,
                        src_label=plabel,
                        src_id=src_id,
                        job_libl=job_libl_snap,
                        pgmref=pgmref_data,
                        obj_desc=obj_stat.get("text", ""),
                        obj_attr=obj_stat.get("attr", ""),
                    )
                    analyzer.run()

                    pgm_lib_for_ds = (pgmref_data.get("pgm_lib") if isinstance(pgmref_data, dict) else "") or exp_lb or (plabel.split("/")[0] if "/" in plabel else "")
                    ds_parser = None
                    if not analyzer.is_cl:
                        ds_preproc = preprocess_source_for_ds_ram(
                            src_lines, src_id, scope_libs, conn, ram_cache, job_libl=job_libl_snap
                        )
                        ds_parser = MiniDSParser(
                            ds_preproc, scope_libs, ds_store, conn=conn,
                            pgm_lib=pgm_lib_for_ds, pgm_name=onm, prog_label=plabel,
                            job_libl=job_libl_snap, pgmref=pgmref_data, ram_cache=ram_cache,
                        )
                        ds_parser.parse_local_only()
                        del ds_preproc

                    payload = analyzer.to_ui_payload()
                    clean_txt = analyzer.build_clean_flow_txt(hide_unused=False)
                    clean_txt_hide = analyzer.build_clean_flow_txt(hide_unused=True)
                    marked_txt = analyzer.build_marked_txt()

                    with sess.lock:
                        ds_store.clear_catalog_only()
                        if ds_parser is not None:
                            ds_store.add_parser_catalog(plabel, ds_parser, replace_same_program=True)
                        payload["ds_catalog"] = [] if analyzer.is_cl else ds_store.serialize_catalog(include_resolved_specs=True)
                        sess.last_analysis["obj_name"] = onm
                        sess.last_analysis["payload"] = payload
                        sess.last_analysis["clean_txt"] = clean_txt
                        sess.last_analysis["clean_txt_hide_unused"] = clean_txt_hide
                        sess.last_analysis["marked_txt"] = marked_txt

                        cache_entry_obj = {
                            "obj_name": onm,
                            "req_obj": raw_obj,
                            "scope_libs": list(scope_libs),
                            "prog_label": plabel,
                            "is_cl": bool(analyzer.is_cl),
                            "src_lines": src_lines,
                            "src_id": src_id,
                            "pgm_lib_for_ds": pgm_lib_for_ds,
                            "pgmref_data": pgmref_data,
                            "payload": payload,
                            "clean_txt": clean_txt,
                            "clean_txt_hide_unused": clean_txt_hide,
                            "marked_txt": marked_txt,
                            "ds_parser": ds_parser,
                            "cached_at": time.time(),
                        }
                        sess.put_cached_analysis(scope_libs, cache_exp_lb, onm, cache_entry_obj)
                        if config.SHARED_SOURCE_CACHE_ENABLED:
                            shared_snap = dict(cache_entry_obj)
                            shared_snap["ds_parser"] = None
                            SHARED_SOURCE_CACHE.put_analysis(host_key, scope_libs, cache_exp_lb, onm, shared_snap)
                        sess.touch()
                        c_cnt = len(sess.analysis_cache)
                        c_list = sess.list_cached_programs()

                    st = payload["stats"]
                    _log_server(
                        f"[ANALYZE] {sess.client_ip} ({user_lbl}) -> {plabel} "
                        f"[{st['active']}/{st['total']} aktif · {st['soft_unused_items']} unused · {st['warnings']} warn]"
                    )
                    resp_payload = {
                        "ok": True,
                        "payload": payload,
                        "from_cache": False,
                        "cache_count": c_cnt,
                        "cached_programs": c_list,
                    }
            except AS400ConnectionLost as e:
                sess.close_and_clear()
                err_resp = (
                    HTTPStatus.UNAUTHORIZED,
                    {
                        "ok": False,
                        "connection_lost": True,
                        "error": f"Koneksi AS/400 terputus saat proses: {e}",
                    },
                )
            except Exception as e:
                _log_server(f"[ERROR]  {sess.client_ip} ({user_lbl}) -> {raw_obj}: {e}")
                err_resp = (HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Error internal: {e}"})
            finally:
                with sess.lock:
                    sess.trim_shared_ram_cache()
                    sess.ram_cache = None

        if err_resp is not None:
            self._send_json(err_resp[0], err_resp[1])
        elif resp_payload is not None:
            self._send_json(HTTPStatus.OK, resp_payload)

    def _handle_ds_load(self, sess, body):
        raw_objs = (body.get("objects") or body.get("object") or "").strip().upper()
        raw_libs_str = (body.get("libraries") or "").strip().upper()
        mode = (body.get("mode") or "append").strip().lower()
        if not raw_objs:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Masukkan minimal 1 nama Object Program (bisa multi dipisah koma)."})
            return

        tokens = list(dict.fromkeys([t.strip().upper() for t in raw_objs.split(",") if t.strip()]))
        with sess.lock:
            if raw_libs_str:
                parts = [l.strip().upper() for l in raw_libs_str.split(",") if l.strip()]
                invalid = [l for l in parts if not is_valid_ibmi_sysname(l)]
                if invalid:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Library tidak valid: {', '.join(invalid)}"})
                    return
                scope_libs = list(dict.fromkeys(parts))
            else:
                scope_libs = list(sess.libl_cache)
            job_libl_snap = list(sess.libl_cache)
            host_key = sess.conn_info.get("host", "")
            user_lbl = sess.conn_info.get("user", "")

        loaded_progs = []
        not_found = []
        no_ds_progs = []
        invalid_objs = []
        missing_lib_objs = []
        added_count = 0
        resp_body = None
        err_resp = None

        with sess.db_lock:
            with sess.lock:
                conn = sess.conn
                ds_store = sess.get_ds_store()
                ram_cache = SHARED_SOURCE_CACHE.get_raw_proxy(host_key) if config.SHARED_SOURCE_CACHE_ENABLED else sess.shared_ram_cache
                sess.ram_cache = ram_cache

            if conn is None or not is_connection_alive(conn):
                sess.close_and_clear()
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "connection_lost": True, "error": "Koneksi AS/400 terputus atau belum login. Silakan login ulang."},
                )
                return

            try:
                if mode == "replace":
                    with sess.lock:
                        ds_store.clear()

                parsed_items = []
                for tk in tokens:
                    exp_lb, onm = tk.split("/", 1) if "/" in tk else ("", tk)
                    if (exp_lb and not is_valid_ibmi_sysname(exp_lb)) or not is_valid_ibmi_sysname(onm):
                        invalid_objs.append(tk)
                        continue
                    if not exp_lb and not scope_libs:
                        missing_lib_objs.append(tk)
                        continue

                    src_lines, plabel, src_id = download_source_3layer_ram(
                        conn, onm, scope_libs, ram_cache, explicit_lib=exp_lb
                    )
                    if src_lines is None:
                        not_found.append(tk)
                        continue

                    preproc = preprocess_source_for_ds_ram(
                        src_lines, src_id, scope_libs, conn, ram_cache, job_libl=job_libl_snap
                    )
                    pgm_lib_for_ds = exp_lb or (plabel.split("/")[0] if "/" in plabel else "")
                    prs = MiniDSParser(
                        preproc, scope_libs, ds_store, conn=conn,
                        pgm_lib=pgm_lib_for_ds, pgm_name=onm, prog_label=plabel,
                        job_libl=job_libl_snap, pgmref=None, ram_cache=ram_cache,
                    )
                    prs.parse_local_only()
                    del preproc
                    parsed_items.append((plabel, src_id, prs))

                with sess.lock:
                    for plabel, src_id, prs in parsed_items:
                        added = ds_store.add_parser_catalog(plabel, prs, replace_same_program=True)
                        added_count += len(added)
                        if added:
                            loaded_progs.append(plabel)
                        else:
                            no_ds_progs.append(f"{plabel} ({src_id})")

                    if missing_lib_objs and not loaded_progs and not not_found and not no_ds_progs:
                        err_resp = (
                            HTTPStatus.BAD_REQUEST,
                            {"ok": False, "error": "Isi kotak Lib (*LIBL) terlebih dahulu atau gunakan format LIB/OBJ (cth: USRLIB/MYPGM)."},
                        )
                    else:
                        sess.touch()
                        cat_data = ds_store.serialize_catalog(include_resolved_specs=True)
                        _log_server(
                            f"[DS-LOAD] {sess.client_ip} ({user_lbl}) -> {', '.join(loaded_progs) or raw_objs} "
                            f"[{added_count} DS dimuat]"
                        )
                        resp_body = {
                            "ok": True,
                            "loaded": loaded_progs,
                            "no_ds": no_ds_progs,
                            "not_found": not_found,
                            "invalid": invalid_objs,
                            "missing_lib": missing_lib_objs,
                            "scope_libs": scope_libs,
                            "added_count": added_count,
                            "catalog": cat_data,
                        }
            except AS400ConnectionLost as e:
                sess.close_and_clear()
                err_resp = (
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "connection_lost": True, "error": f"Koneksi AS/400 terputus saat membaca DS: {e}"},
                )
            except Exception as e:
                _log_server(f"[ERROR]  {sess.client_ip} DS-LOAD {raw_objs}: {e}")
                err_resp = (HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Error membaca DS: {e}"})
            finally:
                with sess.lock:
                    sess.trim_shared_ram_cache()
                    sess.ram_cache = None

        if err_resp is not None:
            self._send_json(err_resp[0], err_resp[1])
        elif resp_body is not None:
            self._send_json(HTTPStatus.OK, resp_body)

    def _handle_ds_resolve(self, sess, body):
        ids = body.get("ids") or []
        if not isinstance(ids, list):
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Parameter 'ids' harus berupa list."})
            return

        with sess.lock:
            ds_store = sess.get_ds_store()
            selected = ds_store.get_by_ids(ids)
            if not selected:
                cat_data = ds_store.serialize_catalog(include_resolved_specs=True)
                self._send_json(HTTPStatus.OK, {"ok": True, "specs": [], "catalog": cat_data})
                return
            need_conn = any(it["ds_obj"].get("needs_db") for it in selected)
            conn = sess.conn

        if need_conn:
            with sess.db_lock:
                with sess.lock:
                    conn = sess.conn
                if conn is None or not is_connection_alive(conn):
                    sess.close_and_clear()
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"ok": False, "connection_lost": True, "error": "Koneksi AS/400 terputus saat menarik definisi LIKE/PF. Silakan login ulang."},
                    )
                    return

        specs = []
        cat_data = None
        err_resp = None
        with sess.db_lock:
            try:
                for it in selected:
                    dobj = it["ds_obj"]
                    prs = it["parser"]
                    prs.conn = conn
                    prs.ensure_ds_resolved_on_demand(dobj, conn=conn)
                    rows = prs.get_clean_rows(dobj)
                    warnings = analyze_payload_integrity(rows, dobj["total_length"])
                    jdata = prs.get_json_structure(dobj)
                    if dobj.get("dim", 0) > 1 or dobj.get("occurs", 0) > 1:
                        jdata = [jdata]
                    specs.append({
                        "id": it["id"],
                        "program": it["prog_label"],
                        "ds_key": it["ds_key"],
                        "total_length": dobj["total_length"],
                        "dim": dobj.get("dim", 0),
                        "occurs": dobj.get("occurs", 0),
                        "field_count": len(rows),
                        "rows": rows,
                        "warnings": warnings,
                        "json_data": jdata,
                    })
                with sess.lock:
                    sess.touch()
                    cat_data = ds_store.serialize_catalog(include_resolved_specs=True)
            except AS400ConnectionLost as e:
                sess.close_and_clear()
                err_resp = (
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "connection_lost": True, "error": f"Koneksi AS/400 terputus saat resolve DS: {e}"},
                )
            except Exception as e:
                _log_server(f"[ERROR]  {sess.client_ip} DS-RESOLVE: {e}")
                err_resp = (HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Error resolve DS: {e}"})

        if err_resp is not None:
            self._send_json(err_resp[0], err_resp[1])
        else:
            self._send_json(HTTPStatus.OK, {"ok": True, "specs": specs, "catalog": cat_data})

    def _handle_ds_export(self, sess, body):
        ids = body.get("ids") or []
        fmt = (body.get("format") or "txt").strip().lower()
        if not ids or not isinstance(ids, list):
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Pilih minimal 1 DS untuk diekspor."})
            return

        with sess.lock:
            ds_store = sess.get_ds_store()
            selected = ds_store.get_by_ids(ids)
            if not selected:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "DS yang dipilih tidak ditemukan di sesi ini."})
                return
            need_db_resolve = any(it["ds_obj"].get("needs_db") for it in selected)
            conn = sess.conn

        if need_db_resolve:
            with sess.db_lock:
                with sess.lock:
                    conn = sess.conn
                if conn is None or not is_connection_alive(conn):
                    sess.close_and_clear()
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"ok": False, "connection_lost": True, "error": "Koneksi AS/400 terputus saat resolve DS untuk ekspor. Silakan login ulang."},
                    )
                    return

        with sess.db_lock:
            try:
                for it in selected:
                    if it["ds_obj"].get("needs_db") or not it["ds_obj"].get("resolved"):
                        it["parser"].conn = conn
                        it["parser"].ensure_ds_resolved_on_demand(it["ds_obj"], conn=conn)
            except AS400ConnectionLost as e:
                sess.close_and_clear()
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "connection_lost": True, "error": f"Koneksi AS/400 terputus: {e}"},
                )
                return
            except Exception as e:
                _log_server(f"[ERROR]  {sess.client_ip} DS-EXPORT: {e}")
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Error ekspor DS: {e}"})
                return

        first_prog_lbl = selected[0].get("prog_label") or ""
        info_ds = selected[0]["ds_key"] if len(selected) == 1 else f"DS_{len(selected)}"

        if fmt == "json":
            out_str = build_ds_json_txt(selected)
            fname = build_export_filename(first_prog_lbl, "", info_ds, "json.txt")
            self._send_bytes(
                HTTPStatus.OK, out_str.encode("utf-8"), "text/plain; charset=utf-8",
                {"Content-Disposition": f'attachment; filename="{fname}"'},
            )
        elif fmt == "xlsx":
            xlsx_bytes = build_ds_spec_xlsx_bytes(selected)
            fname = build_export_filename(first_prog_lbl, "", info_ds, "xlsx")
            self._send_bytes(
                HTTPStatus.OK, xlsx_bytes,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                {"Content-Disposition": f'attachment; filename="{fname}"'},
            )
        elif fmt == "csv":
            csv_str = build_ds_spec_csv(selected)
            fname = build_export_filename(first_prog_lbl, "", info_ds, "csv")
            self._send_bytes(
                HTTPStatus.OK, csv_str.encode("utf-8-sig"), "text/csv; charset=utf-8",
                {"Content-Disposition": f'attachment; filename="{fname}"'},
            )
        else:
            txt_str, _ = build_ds_spec_txt(selected)
            fname = build_export_filename(first_prog_lbl, "", info_ds, "txt")
            self._send_bytes(
                HTTPStatus.OK, txt_str.encode("utf-8"), "text/plain; charset=utf-8",
                {"Content-Disposition": f'attachment; filename="{fname}"'},
            )

    def _handle_rel_analyze(self, sess, body):
        raw_libs = (body.get("libraries") or "").strip().upper()
        raw_tgts = (body.get("targets") or "").strip().upper()
        if not raw_tgts:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Masukkan minimal 1 Target Objek/File (cth: GFPF, YSY8601R)."})
            return

        tokens = list(dict.fromkeys([t.strip().upper() for t in raw_tgts.split(",") if t.strip()]))
        bad_tok = self._validate_target_tokens(tokens)
        if bad_tok:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Target tidak valid: '{bad_tok}'"})
            return

        with sess.lock:
            if raw_libs:
                parts = [l.strip().upper() for l in raw_libs.split(",") if l.strip()]
                invalid = [l for l in parts if not is_valid_ibmi_sysname(l)]
                if invalid:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Library tidak valid: {', '.join(invalid)}"})
                    return
                scope_libs = list(dict.fromkeys(parts))
            else:
                scope_libs = list(sess.libl_cache) if sess.libl_cache else get_all_cached_libs_sorted()

            if not scope_libs:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Masukkan minimal 1 Library pada Scope (*LIBL) atau Sync Cache dulu."})
                return

            last_an_snap = dict(sess.last_analysis)
            job_libl_snap = list(sess.libl_cache)
            host_key = sess.conn_info.get("host", "")
            conn = sess.conn

        res = analyze_full_impact_local(scope_libs, tokens)
        if conn is not None:
            with sess.db_lock:
                try:
                    eff_c = conn if is_connection_alive(conn) else None
                    _apply_session_fallback_rel(
                        res, last_an_snap, scope_libs,
                        conn=eff_c, job_libl=job_libl_snap, host_key=host_key,
                    )
                except AS400ConnectionLost as e:
                    sess.close_and_clear()
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"ok": False, "connection_lost": True, "error": f"Koneksi AS/400 terputus saat analisis relasi: {e}"},
                    )
                    return
        else:
            _apply_session_fallback_rel(res, last_an_snap, scope_libs, conn=None, job_libl=job_libl_snap, host_key=host_key)
        res["lf_details"] = _collect_pf_lf_details_rel(None, res, scope_libs, fetch_keys=False)

        with _REL_INDEX_LOCK:
            missing_libs = [
                lb for lb in scope_libs
                if (lb not in REL_SCANNED_LIBS or lb not in DESC_SCANNED_LIBS or lb not in DBR_SCANNED_LIBS)
            ]
            cached_libs = sorted(lb for lb in (REL_SCANNED_LIBS | DESC_SCANNED_LIBS | DBR_SCANNED_LIBS | set(LIB_META_CACHE.keys())) if lb)
        with sess.lock:
            sess.touch()
        self._send_json(HTTPStatus.OK, {
            "ok": True,
            "result": res,
            "scope_libs": scope_libs,
            "missing_libs": missing_libs,
            "cached_libs": cached_libs,
        })

    def _handle_rel_lf_keys(self, sess, body):
        raw_lfs = body.get("lfs") or []
        if not isinstance(raw_lfs, list) or not raw_lfs:
            self._send_json(HTTPStatus.OK, {"ok": True, "keys_map": {}})
            return
        pairs = []
        for it in raw_lfs[:80]:
            if isinstance(it, dict):
                lb = sanitize_sysname(it.get("lf_lib") or "")
                fn = sanitize_sysname(it.get("lf_name") or "")
                if lb and fn:
                    pairs.append((lb, fn))
        if not pairs:
            self._send_json(HTTPStatus.OK, {"ok": True, "keys_map": {}})
            return
        with sess.db_lock:
            with sess.lock:
                conn = sess.conn
            if conn is None or not is_connection_alive(conn):
                keys_map = _batch_lookup_lf_keys_ram(None, pairs)
            else:
                try:
                    keys_map = _batch_lookup_lf_keys_ram(conn, pairs)
                except AS400ConnectionLost as e:
                    sess.close_and_clear()
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"ok": False, "connection_lost": True, "error": f"Koneksi AS/400 terputus: {e}"},
                    )
                    return
        self._send_json(HTTPStatus.OK, {"ok": True, "keys_map": keys_map})

    def _handle_rel_validate(self, sess, body):
        raw_libs = (body.get("libraries") or "").strip().upper()
        with sess.lock:
            if raw_libs:
                lib_list = list(dict.fromkeys([l.strip().upper() for l in raw_libs.split(",") if l.strip()]))
            else:
                lib_list = get_all_cached_libs_sorted() or list(sess.libl_cache)
            user_lbl = sess.conn_info.get("user", "")
        if not lib_list:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Masukkan minimal 1 Library pada Scope (*LIBL) untuk divalidasi."})
            return
        invalid = [lb for lb in lib_list if not is_valid_ibmi_sysname(lb)]
        if invalid:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Library tidak valid: {', '.join(invalid)}"})
            return

        with sess.db_lock:
            with sess.lock:
                conn = sess.conn
            if conn is None or not is_connection_alive(conn):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Login ke AS/400 diperlukan untuk cek validasi terhadap master."})
                return

            try:
                report = validate_libraries_against_as400(conn, lib_list)
                with sess.lock:
                    sess.touch()
                _log_server(
                    f"[VALIDATE] {sess.client_ip} ({user_lbl}) -> [{', '.join(lib_list)}] "
                    f"({report['elapsed_ms']} ms · delta PGM={report['total_delta_pgms']}, FILE={report['total_delta_files']})"
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "report": report})
            except AS400ConnectionLost as e:
                sess.close_and_clear()
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "connection_lost": True, "error": f"Koneksi AS/400 terputus saat validasi: {e}"})
            except Exception as e:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Gagal validasi cache: {e}"})

    def _handle_rel_sync(self, sess, body):
        raw_libs = (body.get("libraries") or "").strip().upper()
        mode = (body.get("mode") or "incremental").strip().lower()
        if mode not in ("incremental", "delta", "full", "batch_var"):
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Mode sync tidak dikenal: '{mode}'"})
            return
        if not raw_libs:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Masukkan minimal 1 Library untuk disinkronkan."})
            return

        lib_list = list(dict.fromkeys([l.strip().upper() for l in raw_libs.split(",") if l.strip()]))
        invalid = [lb for lb in lib_list if not is_valid_ibmi_sysname(lb)]
        if invalid:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Library tidak valid: {', '.join(invalid)}"})
            return

        with sess.db_lock:
            with sess.lock:
                conn = sess.conn
                user_id = sess.conn_info.get("user") or "USER"
            if conn is None or not is_connection_alive(conn):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Login ke AS/400 diperlukan untuk menjalankan Sync Cache."})
                return

        if not _SYNC_LOCK.acquire(blocking=False):
            with _SYNC_STATE_LOCK:
                curr_user = SERVER_SYNC_STATE.get("user", "klien lain")
                curr_stage = SERVER_SYNC_STATE.get("stage", "")
                curr_pct = SERVER_SYNC_STATE.get("percent", 0)
            self._send_json(HTTPStatus.CONFLICT, {
                "ok": False,
                "error": f"Sinkronisasi sedang berjalan oleh {curr_user} ({curr_pct}% - {curr_stage}). Mohon tunggu.",
            })
            return

        with _SYNC_STATE_LOCK:
            SERVER_SYNC_STATE.update({
                "running": True,
                "user": user_id,
                "ip": sess.client_ip,
                "mode": mode,
                "stage": f"Mempersiapkan sync ({mode.upper()})...",
                "percent": 1,
                "error": "",
            })
            SERVER_SYNC_STATE["logs"].clear()

        try:
            t = threading.Thread(
                target=_bg_sync_worker,
                args=(sess, mode, lib_list, user_id, sess.client_ip, True),
                name="RelasiSyncWorker",
                daemon=True,
            )
            t.start()
        except Exception as e_th:
            with _SYNC_STATE_LOCK:
                SERVER_SYNC_STATE["running"] = False
                SERVER_SYNC_STATE["error"] = str(e_th)
            try:
                _SYNC_LOCK.release()
            except RuntimeError:
                pass
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Gagal memulai worker sinkronisasi: {e_th}"})
            return

        self._send_json(HTTPStatus.OK, {
            "ok": True,
            "message": f"Sinkronisasi {mode.upper()} untuk [{', '.join(lib_list)}] dimulai di background server.",
        })

    def _handle_rel_trace_var(self, sess, body):
        t_lib = clean_val(body.get("target_lib"))
        t_pgm = clean_val(body.get("target_pgm"))
        raw_libs = (body.get("libraries") or "").strip().upper()
        if not t_pgm or not is_valid_ibmi_sysname(t_pgm):
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama program target tidak valid: '{t_pgm}'"})
            return
        if t_lib and not t_lib.startswith("*") and not is_valid_ibmi_sysname(t_lib):
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama library target tidak valid: '{t_lib}'"})
            return
        if raw_libs:
            scope_libs = list(dict.fromkeys([l.strip().upper() for l in raw_libs.split(",") if l.strip()]))
            invalid = [lb for lb in scope_libs if not is_valid_ibmi_sysname(lb)]
            if invalid:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Library tidak valid: {', '.join(invalid)}"})
                return
        else:
            with sess.lock:
                scope_libs = list(sess.libl_cache) or get_all_cached_libs_sorted()

        with sess.db_lock:
            with sess.lock:
                conn = sess.conn
                job_libl_snap = list(sess.libl_cache)
                host_key = sess.conn_info.get("host", "")
                rcache = SHARED_SOURCE_CACHE.get_raw_proxy(host_key) if config.SHARED_SOURCE_CACHE_ENABLED else sess.shared_ram_cache
            if conn is None or not is_connection_alive(conn):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Login ke AS/400 diperlukan untuk melacak *VARIABLE."})
                return

            try:
                trace_variable_calls_for_program(
                    conn, t_lib, t_pgm, scope_libs,
                    job_libl=job_libl_snap, ram_cache=rcache,
                )
            except AS400ConnectionLost as e:
                sess.close_and_clear()
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "connection_lost": True, "error": f"Koneksi terputus saat trace *VARIABLE: {e}"})
                return
            except Exception as e:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Gagal trace *VARIABLE: {e}"})
                return

        cnt = rebuild_all_memory_indexes()
        tgt_q = f"{t_lib}/{t_pgm}" if (t_lib and not t_lib.startswith("*")) else t_pgm
        res = analyze_full_impact_local(scope_libs, [tgt_q])
        self._send_json(HTTPStatus.OK, {"ok": True, "result": res, "total_rel": cnt})

    def _handle_rel_export(self, sess, body):
        raw_libs = (body.get("libraries") or "").strip().upper()
        raw_tgts = (body.get("targets") or "").strip().upper()
        fmt = (body.get("format") or "xlsx").strip().lower()
        tokens = list(dict.fromkeys([t.strip().upper() for t in raw_tgts.split(",") if t.strip()]))
        if not tokens:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Target objek tidak boleh kosong."})
            return
        bad_tok = self._validate_target_tokens(tokens)
        if bad_tok:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Target tidak valid: '{bad_tok}'"})
            return

        with sess.lock:
            if raw_libs:
                parts = [l.strip().upper() for l in raw_libs.split(",") if l.strip()]
                invalid = [l for l in parts if not is_valid_ibmi_sysname(l)]
                if invalid:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Library tidak valid: {', '.join(invalid)}"})
                    return
                scope_libs = list(dict.fromkeys(parts))
            else:
                scope_libs = list(sess.libl_cache) if sess.libl_cache else get_all_cached_libs_sorted()
            last_an_snap = dict(sess.last_analysis)
            job_libl_snap = list(sess.libl_cache)
            host_key = sess.conn_info.get("host", "")
            conn = sess.conn

        res = analyze_full_impact_local(scope_libs, tokens)
        if conn is not None:
            with sess.db_lock:
                try:
                    eff_c = conn if is_connection_alive(conn) else None
                    _apply_session_fallback_rel(
                        res, last_an_snap, scope_libs,
                        conn=eff_c, job_libl=job_libl_snap, host_key=host_key,
                    )
                except AS400ConnectionLost as e:
                    sess.close_and_clear()
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"ok": False, "connection_lost": True, "error": f"Koneksi AS/400 terputus saat ekspor relasi: {e}"},
                    )
                    return
        else:
            _apply_session_fallback_rel(res, last_an_snap, scope_libs, conn=None, job_libl=job_libl_snap, host_key=host_key)
        res["lf_details"] = _collect_pf_lf_details_rel(None, res, scope_libs, fetch_keys=False)

        first_item = (res.get("data") or [{}])[0]
        rel_lib = first_item.get("target_lib") or ""
        rel_obj = first_item.get("target_name") or tokens[0].split("/")[-1]
        if (not rel_lib or rel_lib.startswith("*")) and scope_libs:
            rel_lib = scope_libs[0]
        rel_tag = "relasi" if len(tokens) == 1 else f"relasi_{len(tokens)}_targets"

        if fmt == "xlsx":
            x_bytes = build_rel_xlsx_bytes(res["table_rows"], res["var_debug_rows"], lf_details=res.get("lf_details"))
            fname = build_export_filename(rel_lib, rel_obj, rel_tag, "xlsx")
            self._send_bytes(
                HTTPStatus.OK, x_bytes,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                {"Content-Disposition": f'attachment; filename="{fname}"'},
            )
        elif fmt == "csv":
            headers = [
                "Target Analyzed", "Source Library", "Source Object", "Source Desc",
                "Target Library", "Target Object", "Target Desc",
                "Object Type", "Details / Usage", "Analysis Direction"
            ]
            buf = io.StringIO()
            w = csv.writer(buf, lineterminator="\r\n")
            w.writerow([f"# {REL_APP_TITLE} | {APP_COPYRIGHT}"])
            w.writerow([])
            w.writerow(headers)
            w.writerows([[_safe_csv_cell(c) for c in row] for row in res["table_rows"]])
            if res["var_debug_rows"]:
                w.writerow([])
                w.writerow(["# DETAIL DEBUG TRACE *VARIABLE"])
                w.writerow(["Target Analyzed", "Source Location", "Detection Method", "Variable Name", "Resolved Object", "Resolution Status", "Evidence Line"])
                w.writerows([[_safe_csv_cell(c) for c in row] for row in res["var_debug_rows"]])
            if res.get("lf_details"):
                w.writerow([])
                w.writerow(["# LF RELASI (PF -> LF)"])
                w.writerow(["PF Library", "PF Name", "LF Library", "LF Name", "Description", "Unique", "Key Fields", "Select / Omit"])
                for lf in res["lf_details"]:
                    w.writerow([
                        _safe_csv_cell(lf.get("pf_lib", "")),
                        _safe_csv_cell(lf.get("pf_name", "")),
                        _safe_csv_cell(lf.get("lf_lib", "")),
                        _safe_csv_cell(lf.get("lf_name", "")),
                        _safe_csv_cell(lf.get("desc", "")),
                        "YES" if lf.get("unique") else "NO",
                        _safe_csv_cell(", ".join(lf.get("keys") or [])),
                        _safe_csv_cell("; ".join(lf.get("select_omit") or [])),
                    ])
            fname = build_export_filename(rel_lib, rel_obj, rel_tag, "csv")
            self._send_bytes(
                HTTPStatus.OK, buf.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8",
                {"Content-Disposition": f'attachment; filename="{fname}"'},
            )
        else:
            txt_rep = build_rel_report_txt(res, scope_libs)
            fname = build_export_filename(rel_lib, rel_obj, rel_tag, "txt")
            self._send_bytes(
                HTTPStatus.OK, txt_rep.encode("utf-8"), "text/plain; charset=utf-8",
                {"Content-Disposition": f'attachment; filename="{fname}"'},
            )

    def _handle_rel_impact_tree(self, sess, body):
        raw_libs = (body.get("libraries") or "").strip().upper()
        raw_tgts = (body.get("targets") or "").strip().upper()
        try:
            max_depth = int(body.get("max_depth") or 3)
        except (TypeError, ValueError):
            max_depth = 3
        direction = (body.get("direction") or "downstream").strip().lower()
        if not raw_tgts:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Target objek wajib diisi."})
            return
        tokens = list(dict.fromkeys([t.strip().upper() for t in raw_tgts.split(",") if t.strip()]))
        bad_tok = self._validate_target_tokens(tokens)
        if bad_tok:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Target tidak valid: '{bad_tok}'"})
            return

        with sess.lock:
            if raw_libs:
                parts = [l.strip().upper() for l in raw_libs.split(",") if l.strip()]
                invalid = [l for l in parts if not is_valid_ibmi_sysname(l)]
                if invalid:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Library tidak valid: {', '.join(invalid)}"})
                    return
                scope_libs = list(dict.fromkeys(parts))
            else:
                scope_libs = list(sess.libl_cache) if sess.libl_cache else get_all_cached_libs_sorted()
            if not scope_libs:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Scope Library wajib diisi atau Sync Cache dulu."})
                return
            last_an_snap = dict(sess.last_analysis)
            job_libl_snap = list(sess.libl_cache)
            host_key = sess.conn_info.get("host", "")

        tree_res = build_multilevel_impact_tree(
            scope_libs, tokens, max_depth=max_depth, direction=direction,
            last_analysis=last_an_snap, conn=None,
            job_libl=job_libl_snap, host_key=host_key,
        )
        with sess.lock:
            sess.last_impact_tree = tree_res
            sess.touch()
        self._send_json(HTTPStatus.OK, {"ok": True, "tree_result": tree_res})

    def _handle_diff_compare(self, sess, body):
        raw_lib_a = (body.get("lib_a") or "").strip().upper()
        raw_obj_a = (body.get("obj_a") or "").strip().upper()
        raw_lib_b = (body.get("lib_b") or "").strip().upper()
        raw_obj_b = (body.get("obj_b") or "").strip().upper()
        ign_cmt = bool(body.get("ignore_comments", True))
        ign_ws = bool(body.get("ignore_whitespace", False))
        force_refresh = bool(body.get("force_refresh", False))
        recompute_only = bool(body.get("recompute_only", False))
        if not raw_obj_a or not raw_obj_b:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Obj A dan Obj B wajib diisi."})
            return

        mbr_re = re.compile(rf"^(?:({IBMI_IDENT})/)?({IBMI_IDENT})\(({IBMI_IDENT})\)$")
        with sess.lock:
            libs_a = [l.strip().upper() for l in raw_lib_a.split(",") if l.strip()] if raw_lib_a else list(sess.libl_cache)
            libs_b = [l.strip().upper() for l in raw_lib_b.split(",") if l.strip()] if raw_lib_b else list(sess.libl_cache)
            inv_la = [l for l in libs_a if not is_valid_ibmi_sysname(l)]
            inv_lb = [l for l in libs_b if not is_valid_ibmi_sysname(l)]
            if inv_la:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Lib A tidak valid: {', '.join(inv_la)}"})
                return
            if inv_lb:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Lib B tidak valid: {', '.join(inv_lb)}"})
                return

            ma = mbr_re.match(raw_obj_a)
            if ma:
                exp_a, srcf_a, onm_a = ma.group(1) or "", ma.group(2), ma.group(3)
            else:
                srcf_a = ""
                exp_a, onm_a = raw_obj_a.split("/", 1) if "/" in raw_obj_a else ("", raw_obj_a)

            mb = mbr_re.match(raw_obj_b)
            if mb:
                exp_b, srcf_b, onm_b = mb.group(1) or "", mb.group(2), mb.group(3)
            else:
                srcf_b = ""
                exp_b, onm_b = raw_obj_b.split("/", 1) if "/" in raw_obj_b else ("", raw_obj_b)

            if (exp_a and not is_valid_ibmi_sysname(exp_a)) or not is_valid_ibmi_sysname(onm_a):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Obj A tidak valid: '{raw_obj_a}'"})
                return
            if (exp_b and not is_valid_ibmi_sysname(exp_b)) or not is_valid_ibmi_sysname(onm_b):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Nama Obj B tidak valid: '{raw_obj_b}'"})
                return
            if not exp_a and not libs_a:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Masukkan Lib A atau format LIB/OBJ pada Obj A."})
                return
            if not exp_b and not libs_b:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Masukkan Lib B atau format LIB/OBJ pada Obj B."})
                return

            cache_exp_a = f"{exp_a}:{srcf_a}" if srcf_a else exp_a
            cache_exp_b = f"{exp_b}:{srcf_b}" if srcf_b else exp_b
            pair_key = (tuple(libs_a), cache_exp_a, onm_a, tuple(libs_b), cache_exp_b, onm_b)
            ds_snap = dict(sess.last_diff_sources) if (not force_refresh and sess.last_diff_sources and sess.last_diff_sources.get("key") == pair_key) else None
            host_key = sess.conn_info.get("host", "")
            user_lbl = sess.conn_info.get("user", "")

        # Instant recompute dari RAM (di luar sess.lock agar thread lain tidak terblokir)
        if ds_snap is not None:
            diff_res = compute_rpg_diff(
                ds_snap["lines_a"], ds_snap["lines_b"], label_a=ds_snap["lbl_a"], label_b=ds_snap["lbl_b"],
                ignore_comments=ign_cmt, ignore_whitespace=ign_ws,
            )
            diff_res["from_ram"] = True
            with sess.lock:
                sess.last_diff = diff_res
                sess.touch()
            self._send_json(HTTPStatus.OK, {"ok": True, "diff": diff_res, "from_ram": True})
            return

        if recompute_only:
            self._send_json(HTTPStatus.OK, {"ok": False, "need_fetch": True})
            return

        lines_a = lines_b = None
        lbl_a = lbl_b = ""
        hit_a = hit_b = False
        err_resp = None

        with sess.db_lock:
            with sess.lock:
                conn = sess.conn
                ram_cache = SHARED_SOURCE_CACHE.get_raw_proxy(host_key) if config.SHARED_SOURCE_CACHE_ENABLED else sess.shared_ram_cache
                if force_refresh:
                    sess.evict_cached_analysis(libs_a, cache_exp_a, onm_a)
                    sess.evict_cached_analysis(libs_b, cache_exp_b, onm_b)
                    if config.SHARED_SOURCE_CACHE_ENABLED:
                        SHARED_SOURCE_CACHE.evict_analysis(host_key, libs_a, cache_exp_a, onm_a)
                        SHARED_SOURCE_CACHE.evict_analysis(host_key, libs_b, cache_exp_b, onm_b)
                sess.ram_cache = ram_cache

            if conn is None or not is_connection_alive(conn):
                sess.close_and_clear()
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "connection_lost": True, "error": "Koneksi AS/400 terputus atau belum login. Silakan login ulang."},
                )
                return

            try:
                loc_a_key = ("SRCLOC", tuple([exp_a] if exp_a else libs_a), onm_a)
                loc_b_key = ("SRCLOC", tuple([exp_b] if exp_b else libs_b), onm_b)
                hit_a = (loc_a_key in ram_cache) if not srcf_a else any(("SRC", lb, srcf_a, onm_a) in ram_cache for lb in ([exp_a] if exp_a else libs_a))
                hit_b = (loc_b_key in ram_cache) if not srcf_b else any(("SRC", lb, srcf_b, onm_b) in ram_cache for lb in ([exp_b] if exp_b else libs_b))

                if srcf_a:
                    for c_lb in ([exp_a] if exp_a else libs_a):
                        tmp_l, _ = fetch_source_to_ram(conn, c_lb, srcf_a, onm_a, ram_cache)
                        if tmp_l is not None:
                            lines_a, lbl_a = tmp_l, f"{c_lb}/{srcf_a}({onm_a})"
                            break
                else:
                    lines_a, lbl_a, _ = download_source_3layer_ram(conn, onm_a, libs_a, ram_cache, explicit_lib=exp_a)

                if lines_a is None:
                    err_resp = (HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Source A '{raw_obj_a}' tidak ditemukan di [{', '.join([exp_a] if exp_a else libs_a)}]."})
                else:
                    if srcf_b:
                        for c_lb in ([exp_b] if exp_b else libs_b):
                            tmp_l, _ = fetch_source_to_ram(conn, c_lb, srcf_b, onm_b, ram_cache)
                            if tmp_l is not None:
                                lines_b, lbl_b = tmp_l, f"{c_lb}/{srcf_b}({onm_b})"
                                break
                    else:
                        lines_b, lbl_b, _ = download_source_3layer_ram(conn, onm_b, libs_b, ram_cache, explicit_lib=exp_b)
                    if lines_b is None:
                        err_resp = (HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Source B '{raw_obj_b}' tidak ditemukan di [{', '.join([exp_b] if exp_b else libs_b)}]."})
            except AS400ConnectionLost as e:
                sess.close_and_clear()
                err_resp = (HTTPStatus.UNAUTHORIZED, {"ok": False, "connection_lost": True, "error": f"Koneksi terputus saat RPG Diff: {e}"})
            except Exception as e:
                err_resp = (HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Error RPG Diff: {e}"})
            finally:
                with sess.lock:
                    sess.trim_shared_ram_cache()
                    sess.ram_cache = None

        if err_resp is not None:
            self._send_json(err_resp[0], err_resp[1])
            return

        diff_res = compute_rpg_diff(lines_a, lines_b, label_a=lbl_a, label_b=lbl_b, ignore_comments=ign_cmt, ignore_whitespace=ign_ws)
        diff_res["from_ram"] = bool(hit_a and hit_b)
        with sess.lock:
            sess.last_diff_sources = {
                "key": pair_key, "lines_a": lines_a, "lines_b": lines_b,
                "lbl_a": lbl_a, "lbl_b": lbl_b,
            }
            sess.last_diff = diff_res
            sess.touch()
        ram_tag = " [RAM]" if (hit_a and hit_b) else ""
        _log_server(f"[DIFF]   {sess.client_ip} ({user_lbl}) -> {lbl_a} vs {lbl_b} ({diff_res['total_changes']} beda){ram_tag}")
        self._send_json(HTTPStatus.OK, {"ok": True, "diff": diff_res, "from_ram": bool(hit_a and hit_b)})


# ======================================================================
# 5. ENTRY POINT
# ======================================================================
def _bind_server_with_fallback(bind_host, preferred_port):
    max_try = min(preferred_port + 20, 65536)
    ports_to_try = [preferred_port] if preferred_port == 0 else list(range(preferred_port, max_try)) + [0]
    last_err = None
    for p in ports_to_try:
        try:
            srv = LANThreadingHTTPServer((bind_host, p), RPGFlowHTTPHandler)
            srv.daemon_threads = True
            return srv
        except OSError as e:
            last_err = e
    raise last_err


def main():
    # Mutable runtime settings live in rpg_flow_reader.config

    if sys.stdout is None:
        try:
            sys.stdout = open(os.devnull, "w", encoding="utf-8")
        except Exception:
            pass
    if sys.stderr is None:
        try:
            sys.stderr = open(os.devnull, "w", encoding="utf-8")
        except Exception:
            pass

    base_dir = get_app_base_dir()
    saved_cfg = load_app_config(base_dir)

    parser = argparse.ArgumentParser(description=APP_TITLE)
    parser.add_argument("--port", type=int, default=None, help=f"Port HTTP (default config.json: {saved_cfg['port']})")
    parser.add_argument("--local-only", action="store_true", default=None, help="Kunci akses hanya ke laptop ini saja (127.0.0.1)")
    parser.add_argument("--lan", action="store_true", default=False, help="Paksa mode Multi-User LAN (0.0.0.0)")
    parser.add_argument("--idle-timeout", type=int, default=None, help=f"Batas auto-logout idle menit (default config.json: {saved_cfg['idle_timeout']})")
    parser.add_argument("--no-browser", action="store_true", default=None, help="Jangan buka browser otomatis saat server mulai")
    parser.add_argument("--shared-cache", action="store_true", default=False, help="Aktifkan Shared RAM Cache source bersama untuk 1 Tim LAN")
    parser.add_argument("--no-shared-cache", action="store_true", default=False, help="Nonaktifkan Shared RAM Cache (isolasi RAM per-user)")
    parser.add_argument("--no-dialog", action="store_true", default=False, help="Lewati dialog konfigurasi launcher dan langsung jalankan server")
    parser.add_argument("--test", action="store_true", default=False, help="Jalankan unit test otomatis (offline)")
    args = parser.parse_args()

    if args.test:
        from tests.test_suite import run_unit_tests
        sys.exit(run_unit_tests())

    if args.port is not None and not (0 <= args.port <= 65535):
        parser.error("--port harus berada di rentang 0..65535.")

    has_cli_override = any([
        args.no_dialog,
        args.port is not None,
        args.local_only is True,
        args.lan is True,
        args.idle_timeout is not None,
        args.no_browser is True,
        args.shared_cache is True,
        args.no_shared_cache is True,
    ])

    eff_cfg = dict(saved_cfg)
    if not has_cli_override:
        proceed, chosen_cfg = show_launcher_dialog(saved_cfg, base_dir)
        if not proceed:
            return
        eff_cfg = chosen_cfg
        save_app_config(eff_cfg, base_dir)
    else:
        if args.port is not None:
            eff_cfg["port"] = args.port
        if args.local_only:
            eff_cfg["local_only"] = True
        elif args.lan:
            eff_cfg["local_only"] = False
        if args.idle_timeout is not None:
            eff_cfg["idle_timeout"] = max(1, args.idle_timeout)
        if args.no_browser:
            eff_cfg["open_browser"] = False
        if args.shared_cache:
            eff_cfg["shared_source_cache"] = True
        elif args.no_shared_cache:
            eff_cfg["shared_source_cache"] = False

    config.SESSION_IDLE_TIMEOUT = max(60, int(eff_cfg["idle_timeout"]) * 60)
    config.SERVER_BIND_HOST = "127.0.0.1" if eff_cfg["local_only"] else "0.0.0.0"
    config.SHARED_SOURCE_CACHE_ENABLED = bool(eff_cfg.get("shared_source_cache", False))

    install_exit_handlers()
    log_path = init_session_logger(base_dir)

    server = _bind_server_with_fallback(config.SERVER_BIND_HOST, int(eff_cfg["port"]))
    config.HTTP_SERVER_REF = server

    _, actual_port = server.server_address
    local_url = f"http://127.0.0.1:{actual_port}/"
    lan_ips = [] if eff_cfg["local_only"] else detect_lan_ips()

    init_rel_sqlite_db()
    rel_cnt = rebuild_all_memory_indexes()
    _log_server(f"[CACHE]  Relasi Objek SQLite ({REL_SQLITE_FILENAME}): {rel_cnt} relasi ({len(DESC_CACHE)} desc, {len(DBR_CACHE)} PF->LF, {len(VAR_TRACED_PGMS)} *VAR)")
    reaper = threading.Thread(target=_reaper_loop, name="SessionIdleReaper", daemon=True)
    reaper.start()

    _log_server(f"[START]  URL Lokal (Laptop Server) : {local_url}")
    if not eff_cfg["local_only"]:
        if lan_ips:
            for ip in lan_ips:
                _log_server(f"[START]  URL Jaringan (Laptop Lain): http://{ip}:{actual_port}/")
        else:
            _log_server(f"[WARN]   IP LAN tidak terdeteksi otomatis. Cek 'ipconfig', akses port :{actual_port}")
        _log_server(f"[CONFIG] Mode: MULTI-USER LAN (0.0.0.0) | Port: {actual_port} | Idle Timeout: {eff_cfg['idle_timeout']}m")
    else:
        _log_server(f"[CONFIG] Mode: LOCALHOST ONLY (127.0.0.1) | Port: {actual_port} | Idle Timeout: {eff_cfg['idle_timeout']}m")
    if log_path:
        _log_server(f"[CONFIG] File Log Sesi             : {log_path}")
    _log_server(f"[CONFIG] Shared Source RAM Cache   : {'AKTIF (Tim LAN · maks ' + str(SHARED_SERVER_ANALYSIS_MAX) + ' program)' if config.config.SHARED_SOURCE_CACHE_ENABLED else 'TERISOLASI PER-USER (default)'}")
    _log_server(f"[CONFIG] File Konfigurasi          : {get_config_path(base_dir)}")
    _log_server("[INFO]   Tekan Ctrl+C di terminal atau tombol 'Matikan Server' di Web UI untuk berhenti bersih.")

    if eff_cfg.get("open_browser", True):
        t_browser = threading.Timer(0.6, lambda: webbrowser.open(local_url))
        t_browser.daemon = True
        t_browser.start()

    try:
        server.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        _log_server("[INFO]   Aplikasi dihentikan oleh pengguna.")
    finally:
        try:
            server.server_close()
        except Exception:
            pass
        force_cleanup()
        if sys.stdout is not None:
            try:
                print(f"Seluruh sesi & koneksi ODBC ditutup dengan bersih. Terima kasih! [{APP_COPYRIGHT}]")
            except Exception:
                pass



