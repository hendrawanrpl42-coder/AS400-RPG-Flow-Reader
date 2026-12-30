"""Multi-user LAN session management, thread-safe LRU caches, and graceful shutdown."""

import atexit
import ctypes
import os
import secrets
import signal
import socket
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager

from . import config
from .utils import clean_val
from .config import (
    ANALYSIS_CACHE_MAX,
    REAPER_INTERVAL_SEC,
    SHARED_RAM_CACHE_MAX,
    SHARED_SERVER_ANALYSIS_MAX,
    SHARED_SERVER_RAW_MAX,
    UNAUTH_IDLE_TIMEOUT,
    _CLEANUP_LOCK,
    _REAPER_STOP_EVENT,
    _log_server,
    close_session_logger,
    is_localhost_ip,
)

class SharedServerSourceCache:
    """
    v8.4: Shared Server RAM Cache opsional untuk 1 Tim LAN (diaktifkan via config.json / launcher / --shared-cache).
    Menyimpan hasil analisis & raw source/copybook di RAM server (LRU, per host AS/400) agar program yang
    sudah dibuka Rekan A langsung terbuka instan saat diakses Rekan B di host yang sama.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._analysis = OrderedDict()   # (host_up, tuple(scope_libs), exp_lb, onm) -> snapshot
        self._raw = OrderedDict()        # (host_up, raw_key) -> cached value

    def _h(self, host):
        return clean_val(host) or "__LOCAL__"

    def get_analysis(self, host, scope_libs, exp_lb, onm):
        h = self._h(host)
        sc_tuple = tuple(scope_libs or ())
        with self._lock:
            req_key = (h, sc_tuple, exp_lb or "", onm)
            if req_key in self._analysis:
                self._analysis.move_to_end(req_key)
                return req_key, self._analysis[req_key]
            if exp_lb:
                target_lbl = f"{exp_lb}/{onm}"
                for k in reversed(list(self._analysis.keys())):
                    if k[0] == h and k[1] == sc_tuple and self._analysis[k].get("prog_label") == target_lbl:
                        self._analysis.move_to_end(k)
                        return k, self._analysis[k]
            else:
                # Fallback 2: hanya cocokkan jika berada di library teratas scope (mencegah shadowing PATCHLIB vs BASELIB)
                top_sc = sc_tuple[0] if sc_tuple else ""
                for k in reversed(list(self._analysis.keys())):
                    ent = self._analysis[k]
                    if k[0] == h and k[1] == sc_tuple and ent.get("obj_name") == onm:
                        p_lb = (ent.get("prog_label") or "").split("/", 1)[0]
                        if not sc_tuple or p_lb == top_sc:
                            self._analysis.move_to_end(k)
                            return k, ent
            return None, None

    def put_analysis(self, host, scope_libs, exp_lb, onm, entry):
        h = self._h(host)
        req_key = (h, tuple(scope_libs or ()), exp_lb or "", onm)
        with self._lock:
            self._analysis[req_key] = entry
            self._analysis.move_to_end(req_key)
            while len(self._analysis) > SHARED_SERVER_ANALYSIS_MAX:
                self._analysis.popitem(last=False)

    def evict_analysis(self, host, scope_libs, exp_lb, onm):
        h = self._h(host)
        sc_tuple = tuple(scope_libs or ())
        clean_exp = (exp_lb or "").split(":", 1)[0]
        target_lbl = f"{clean_exp}/{onm}" if clean_exp else ""
        with self._lock:
            for k in list(self._analysis.keys()):
                ent = self._analysis[k]
                if k[0] == h and k[3] == onm and (k[1] == sc_tuple or (target_lbl and ent.get("prog_label") == target_lbl)):
                    self._analysis.pop(k, None)
            for rk in list(self._raw.keys()):
                if rk[0] != h or not isinstance(rk[1], tuple) or not rk[1]:
                    continue
                inner = rk[1]
                if inner[0] == "SRC" and len(inner) >= 4 and inner[3] == onm:
                    self._raw.pop(rk, None)
                elif inner[0] in ("SRCLOC", "SRC_MISS", "PGMREF", "FILEMETA_V5") and len(inner) >= 3 and inner[2] == onm:
                    self._raw.pop(rk, None)
                elif inner[0] == "PGMREF" and len(inner) >= 4 and inner[3] == onm:
                    self._raw.pop(rk, None)
                elif inner[0] == "FILEMETA_V5" and len(inner) >= 4 and inner[3] == onm:
                    self._raw.pop(rk, None)
        from .ibmi_odbc import _evict_obj_stat_cache
        _evict_obj_stat_cache(host, onm)

    def get_raw_proxy(self, host):
        """Mengembalikan dict-like wrapper thread-safe ke shared raw RAM cache per host."""
        return _HostRawCacheProxy(self, self._h(host))

    def raw_get(self, host_up, key, default=None):
        fk = (host_up, key)
        with self._lock:
            if fk in self._raw:
                self._raw.move_to_end(fk)
                return self._raw[fk]
            return default

    def raw_set(self, host_up, key, val):
        fk = (host_up, key)
        with self._lock:
            self._raw[fk] = val
            self._raw.move_to_end(fk)
            while len(self._raw) > SHARED_SERVER_RAW_MAX:
                self._raw.popitem(last=False)

    def raw_contains(self, host_up, key):
        with self._lock:
            return (host_up, key) in self._raw

    def raw_keys(self, host_up=None):
        with self._lock:
            if host_up is None:
                return [k[1] for k in self._raw.keys()]
            h = self._h(host_up)
            return [k[1] for k in self._raw.keys() if k[0] == h]

    def raw_items_for_host(self, host_up):
        with self._lock:
            return [(k[1], v) for k, v in self._raw.items() if k[0] == host_up]

    def raw_pop(self, host_up, key, default=None):
        with self._lock:
            return self._raw.pop((host_up, key), default)

    def raw_len_for_host(self, host_up):
        with self._lock:
            return sum(1 for k in self._raw.keys() if k[0] == host_up)

    def count(self):
        with self._lock:
            return len(self._analysis)

    def clear(self):
        with self._lock:
            self._analysis.clear()
            self._raw.clear()


class _HostRawCacheProxy:
    """Wrapper dict-kompatibel untuk SharedServerSourceCache._raw per host AS/400."""

    def __init__(self, store, host_up):
        self._store = store
        self._h = host_up

    def __contains__(self, key):
        return self._store.raw_contains(self._h, key)

    def __getitem__(self, key):
        val = self._store.raw_get(self._h, key, _MISSING_SENTINEL)
        if val is _MISSING_SENTINEL:
            raise KeyError(key)
        return val

    def __setitem__(self, key, val):
        self._store.raw_set(self._h, key, val)

    def get(self, key, default=None):
        return self._store.raw_get(self._h, key, default)

    def items(self):
        return self._store.raw_items_for_host(self._h)

    def keys(self):
        with self._store._lock:
            return [k[1] for k in self._store._raw.keys() if k[0] == self._h]

    def __iter__(self):
        return iter(self.keys())

    def __len__(self):
        return self._store.raw_len_for_host(self._h)

    def pop(self, key, default=None):
        return self._store.raw_pop(self._h, key, default)

    def clear(self):
        pass


class ThreadSafeLRUCache:
    """Dict-kompatibel LRU thread-safe untuk source/copybook/metadata per sesi."""

    def __init__(self, max_size=SHARED_RAM_CACHE_MAX):
        self._lock = threading.RLock()
        self._d = OrderedDict()
        self._max_size = max_size

    def __contains__(self, key):
        with self._lock:
            return key in self._d

    def __getitem__(self, key):
        with self._lock:
            val = self._d[key]
            self._d.move_to_end(key)
            return val

    def __setitem__(self, key, val):
        with self._lock:
            self._d[key] = val
            self._d.move_to_end(key)
            while self._max_size > 0 and len(self._d) > self._max_size:
                self._d.popitem(last=False)

    def get(self, key, default=None):
        with self._lock:
            if key in self._d:
                self._d.move_to_end(key)
                return self._d[key]
            return default

    def items(self):
        with self._lock:
            return list(self._d.items())

    def keys(self):
        with self._lock:
            return list(self._d.keys())

    def __iter__(self):
        return iter(self.keys())

    def __len__(self):
        with self._lock:
            return len(self._d)

    def pop(self, key, default=None):
        with self._lock:
            return self._d.pop(key, default)

    def popitem(self, last=False):
        with self._lock:
            return self._d.popitem(last=last)

    def move_to_end(self, key, last=True):
        with self._lock:
            self._d.move_to_end(key, last=last)

    def clear(self):
        with self._lock:
            self._d.clear()

    def trim(self, max_size=None):
        lim = self._max_size if max_size is None else max_size
        with self._lock:
            while lim > 0 and len(self._d) > lim:
                self._d.popitem(last=False)


_MISSING_SENTINEL = object()
SHARED_SOURCE_CACHE = SharedServerSourceCache()

class ClientSession:
    def __init__(self, token, client_ip):
        self.token = token
        self.client_ip = client_ip
        self.is_local = is_localhost_ip(client_ip)
        self.lock = threading.RLock()
        self.db_lock = threading.RLock()
        self.in_flight = 0
        self.created_at = time.time()
        self.last_active = self.created_at
        self.conn = None
        self.libl_cache = []
        self.ram_cache = None
        self.conn_info = {
            "connected": False,
            "host": "",
            "user": "",
            "driver": "",
            "libl": [],
        }
        self.last_analysis = {
            "obj_name": "",
            "payload": None,
            "clean_txt": "",
            "clean_txt_hide_unused": "",
            "marked_txt": "",
        }
        self.last_diff = None
        self.last_diff_sources = None
        self.last_impact_tree = None
        self.ds_store = None  # Diinisialisasi lazy sebagai DSSpecStore() per-sesi
        self.analysis_cache = OrderedDict()    # (tuple(scope_libs), exp_lb, onm) -> full analyzed snapshot
        self.shared_ram_cache = ThreadSafeLRUCache(SHARED_RAM_CACHE_MAX)  # ("SRC"|"SRCLOC"|"PGMREF"|"FILEMETA_V5", ...) -> cached data

    @contextmanager
    def track_request(self):
        with self.lock:
            self.in_flight += 1
            self.touch()
        try:
            yield
        finally:
            with self.lock:
                self.in_flight = max(0, self.in_flight - 1)
                self.touch()

    def touch(self):
        self.last_active = time.time()

    def get_cached_analysis(self, scope_libs, exp_lb, onm):
        """Ambil hasil analisis dari RAM sesi (LRU) jika program & scope sama sudah pernah dibuka."""
        with self.lock:
            sc_tuple = tuple(scope_libs or ())
            req_key = (sc_tuple, exp_lb or "", onm)
            if req_key in self.analysis_cache:
                self.analysis_cache.move_to_end(req_key)
                return req_key, self.analysis_cache[req_key]

            # Fallback 1: user membuka LIB/OBJ secara eksplisit padahal sebelumnya dibuka dengan OBJ saja di scope sama
            if exp_lb:
                target_lbl = f"{exp_lb}/{onm}"
                for k in reversed(list(self.analysis_cache.keys())):
                    ent = self.analysis_cache[k]
                    if k[0] == sc_tuple and ent.get("prog_label") == target_lbl:
                        self.analysis_cache.move_to_end(k)
                        return k, ent
            else:
                # Fallback 2: user membuka OBJ saja padahal sebelumnya dibuka dengan LIB/OBJ di top library scope
                top_sc = sc_tuple[0] if sc_tuple else ""
                for k in reversed(list(self.analysis_cache.keys())):
                    ent = self.analysis_cache[k]
                    if k[0] == sc_tuple and ent.get("obj_name") == onm:
                        p_lb = (ent.get("prog_label") or "").split("/", 1)[0]
                        if not sc_tuple or p_lb == top_sc:
                            self.analysis_cache.move_to_end(k)
                            return k, ent
            return None, None

    def put_cached_analysis(self, scope_libs, exp_lb, onm, entry):
        with self.lock:
            req_key = (tuple(scope_libs or ()), exp_lb or "", onm)
            self.analysis_cache[req_key] = entry
            self.analysis_cache.move_to_end(req_key)
            while len(self.analysis_cache) > ANALYSIS_CACHE_MAX:
                self.analysis_cache.popitem(last=False)

    def evict_cached_analysis(self, scope_libs, exp_lb, onm):
        """Hapus cache analisis & source mentah milik 1 objek (dipakai saat tombol Refresh paksa)."""
        with self.lock:
            sc_tuple = tuple(scope_libs or ())
            clean_exp = (exp_lb or "").split(":", 1)[0]
            target_lbl = f"{clean_exp}/{onm}" if clean_exp else ""
            for k in list(self.analysis_cache.keys()):
                ent = self.analysis_cache[k]
                if k[2] == onm and (k[0] == sc_tuple or (target_lbl and ent.get("prog_label") == target_lbl)):
                    self.analysis_cache.pop(k, None)
            # Evict juga raw source, SRCLOC, dan PGMREF milik objek ini dari shared_ram_cache
            for rk in list(self.shared_ram_cache.keys()):
                if not isinstance(rk, tuple) or not rk:
                    continue
                if rk[0] == "SRC" and len(rk) >= 4 and rk[3] == onm:
                    self.shared_ram_cache.pop(rk, None)
                elif rk[0] in ("SRCLOC", "SRC_MISS", "PGMREF", "FILEMETA_V5") and len(rk) >= 3 and rk[2] == onm:
                    self.shared_ram_cache.pop(rk, None)
                elif rk[0] == "PGMREF" and len(rk) >= 4 and rk[3] == onm:
                    self.shared_ram_cache.pop(rk, None)
                elif rk[0] == "FILEMETA_V5" and len(rk) >= 4 and rk[3] == onm:
                    self.shared_ram_cache.pop(rk, None)
            from .ibmi_odbc import _evict_obj_stat_cache
            _evict_obj_stat_cache(self.conn_info.get("host", ""), onm)

    def trim_shared_ram_cache(self):
        self.shared_ram_cache.trim(SHARED_RAM_CACHE_MAX)

    def clear_ram_caches(self):
        with self.lock:
            self.analysis_cache.clear()
            self.shared_ram_cache.clear()

    def activate_cached_analysis(self, entry, from_shared=False):
        """Sinkronkan last_analysis & katalog Spek DS sesi dengan program yang diambil dari RAM cache."""
        with self.lock:
            payload_ref = dict(entry["payload"]) if from_shared else entry["payload"]
            host_key = self.conn_info.get("host", "")
            job_libl = list(self.libl_cache)
            conn_ref = self.conn
            ds_store = self.get_ds_store()
            ds_store.clear_catalog_only()

        if entry.get("is_cl"):
            payload_ref["ds_catalog"] = []
        elif from_shared and entry.get("src_lines") is not None:
            ram_c = SHARED_SOURCE_CACHE.get_raw_proxy(host_key) if config.SHARED_SOURCE_CACHE_ENABLED else self.shared_ram_cache
            if len(ram_c) == 0 and len(self.shared_ram_cache) > 0:
                ram_c = self.shared_ram_cache
            # Jalankan preprocess & MiniDSParser di luar self.lock agar thread lain tidak terblokir
            from .ds_parser import MiniDSParser, preprocess_source_for_ds_ram
            with self.db_lock:
                ds_preproc = preprocess_source_for_ds_ram(
                    entry["src_lines"], entry.get("src_id", ""), entry.get("scope_libs") or [],
                    conn_ref, ram_c, job_libl=job_libl
                )
                ds_p = MiniDSParser(
                    ds_preproc, entry.get("scope_libs") or [], ds_store, conn=conn_ref,
                    pgm_lib=entry.get("pgm_lib_for_ds", ""), pgm_name=entry["obj_name"],
                    prog_label=entry["prog_label"], job_libl=job_libl, pgmref=entry.get("pgmref_data"),
                    ram_cache=ram_c,
                )
                ds_p.parse_local_only()
            with self.lock:
                ds_store.add_parser_catalog(entry["prog_label"], ds_p, replace_same_program=True)
                payload_ref["ds_catalog"] = ds_store.serialize_catalog(include_resolved_specs=True)
        else:
            with self.lock:
                ds_parser = entry.get("ds_parser")
                if ds_parser is not None:
                    ds_parser.ds_store = ds_store
                    ds_store.add_parser_catalog(entry["prog_label"], ds_parser, replace_same_program=True)
                    payload_ref["ds_catalog"] = ds_store.serialize_catalog(include_resolved_specs=True)

        with self.lock:
            self.last_analysis["obj_name"] = entry["obj_name"]
            self.last_analysis["payload"] = payload_ref
            self.last_analysis["clean_txt"] = entry["clean_txt"]
            self.last_analysis["clean_txt_hide_unused"] = entry["clean_txt_hide_unused"]
            self.last_analysis["marked_txt"] = entry["marked_txt"]
            self.touch()
            return payload_ref

    def list_cached_programs(self):
        with self.lock:
            out = []
            for ent in reversed(list(self.analysis_cache.values())):
                meta = (ent.get("payload") or {}).get("meta") or {}
                st = (ent.get("payload") or {}).get("stats") or {}
                out.append({
                    "program": ent.get("prog_label", ""),
                    "object": ent.get("req_obj", ent.get("obj_name", "")),
                    "libraries": ", ".join(ent.get("scope_libs") or []),
                    "source": meta.get("source", ""),
                    "active": st.get("active", 0),
                })
            return out

    def clear_analysis(self):
        with self.lock:
            self.last_analysis["obj_name"] = ""
            self.last_analysis["payload"] = None
            self.last_analysis["clean_txt"] = ""
            self.last_analysis["clean_txt_hide_unused"] = ""
            self.last_analysis["marked_txt"] = ""
            self.last_diff = None
            self.last_diff_sources = None
            self.last_impact_tree = None

    def set_connection(self, conn, host="", user="", driver="", libl=None):
        with self.lock:
            self.conn = conn
            self.libl_cache = list(libl or [])
            self.conn_info = {
                "connected": conn is not None,
                "host": host if conn is not None else "",
                "user": user if conn is not None else "",
                "driver": driver if conn is not None else "",
                "libl": list(self.libl_cache) if conn is not None else [],
            }
            self.touch()

    def snapshot_conn_info(self):
        with self.lock:
            return dict(self.conn_info)

    def get_ds_store(self):
        with self.lock:
            if self.ds_store is None:
                from .ds_parser import DSSpecStore
                self.ds_store = DSSpecStore()
            return self.ds_store

    def close_and_clear(self):
        conn_to_close = None
        with self.lock:
            conn_to_close = self.conn
            self.conn = None
            if self.ram_cache is not None:
                try:
                    self.ram_cache.clear()
                except Exception:
                    pass
                self.ram_cache = None
            self.libl_cache.clear()
            self.conn_info = {
                "connected": False,
                "host": "",
                "user": "",
                "driver": "",
                "libl": [],
            }
            self.clear_analysis()
            self.clear_ram_caches()
            if self.ds_store is not None:
                try:
                    self.ds_store.clear()
                except Exception:
                    pass
                self.ds_store = None
        if conn_to_close is not None:
            try:
                conn_to_close.close()
            except Exception:
                pass


MAX_SESSIONS_TOTAL = 200
MAX_SESSIONS_PER_IP = 25


class SessionManager:
    def __init__(self):
        self._lock = threading.RLock()
        self._sessions = {}

    def create_session(self, client_ip):
        token = secrets.token_urlsafe(32)
        sess = ClientSession(token, client_ip)
        evict_list = []
        with self._lock:
            # Batasi jumlah sesi per IP & total agar tahan DoS GET /
            ip_sessions = [
                (s.last_active, t, s)
                for t, s in self._sessions.items()
                if s.client_ip == client_ip and not s.conn_info.get("connected", False) and s.in_flight == 0
            ]
            if len(ip_sessions) >= MAX_SESSIONS_PER_IP:
                ip_sessions.sort(key=lambda x: x[0])
                for _, old_tok, _ in ip_sessions[:len(ip_sessions) - MAX_SESSIONS_PER_IP + 1]:
                    old_s = self._sessions.pop(old_tok, None)
                    if old_s is not None:
                        evict_list.append(old_s)
            if len(self._sessions) >= MAX_SESSIONS_TOTAL:
                unauth = [
                    (s.last_active, t, s)
                    for t, s in self._sessions.items()
                    if not s.conn_info.get("connected", False) and s.in_flight == 0
                ]
                unauth.sort(key=lambda x: x[0])
                for _, old_tok, _ in unauth[:max(1, len(self._sessions) - MAX_SESSIONS_TOTAL + 1)]:
                    old_s = self._sessions.pop(old_tok, None)
                    if old_s is not None:
                        evict_list.append(old_s)
            self._sessions[token] = sess
        for old_s in evict_list:
            old_s.close_and_clear()
        return sess

    def get_session(self, token):
        if not token:
            return None
        with self._lock:
            sess = self._sessions.get(token)
        if sess is not None:
            with sess.lock:
                sess.touch()
        return sess

    def remove_session(self, token):
        if not token:
            return None
        with self._lock:
            sess = self._sessions.pop(token, None)
        if sess is not None:
            sess.close_and_clear()
        return sess

    def reap_idle(self):
        now = time.time()
        expired = []
        with self._lock:
            for tok, sess in list(self._sessions.items()):
                with sess.lock:
                    if sess.in_flight > 0:
                        continue
                    idle_sec = now - sess.last_active
                    is_conn = sess.conn_info.get("connected", False)
                limit = config.SESSION_IDLE_TIMEOUT if is_conn else UNAUTH_IDLE_TIMEOUT
                if idle_sec > limit:
                    popped = self._sessions.pop(tok, None)
                    if popped is not None:
                        expired.append(popped)
        for sess in expired:
            snap = sess.snapshot_conn_info()
            was_conn = snap.get("connected", False)
            u_info = f"{snap.get('user', '')}@{snap.get('host', '')}" if was_conn else "belum login"
            sess.close_and_clear()
            if was_conn:
                _log_server(f"[IDLE-TIMEOUT] Sesi {sess.client_ip} ({u_info}) ditutup otomatis & RAM dibersihkan.")

    def close_all(self):
        with self._lock:
            all_sess = list(self._sessions.values())
            self._sessions.clear()
        for sess in all_sess:
            sess.close_and_clear()


SESSION_MGR = SessionManager()


def _reaper_loop():
    while not _REAPER_STOP_EVENT.wait(REAPER_INTERVAL_SEC):
        try:
            SESSION_MGR.reap_idle()
        except Exception:
            pass


# ======================================================================
# GRACEFUL SHUTDOWN & CLEANUP HANDLERS
# ======================================================================
def force_cleanup():
    global _CLEANUP_DONE
    with _CLEANUP_LOCK:
        if _CLEANUP_DONE:
            return
        _CLEANUP_DONE = True
    _REAPER_STOP_EVENT.set()
    SESSION_MGR.close_all()
    SHARED_SOURCE_CACHE.clear()
    close_session_logger()


def _signal_handler(signum, frame):
    srv = config.HTTP_SERVER_REF
    if srv is not None:
        threading.Thread(target=srv.shutdown, daemon=True).start()
    else:
        threading.Thread(target=force_cleanup, daemon=True).start()
    raise KeyboardInterrupt()


def install_exit_handlers():
    global _WIN_HANDLER_REF
    atexit.register(force_cleanup)
    for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK", "SIGHUP"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _signal_handler)
            except Exception:
                pass

    if os.name == "nt":
        try:
            from ctypes import wintypes
            HANDLER_ROUTINE = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

            def _win_ctrl_handler(ctrl_type):
                if ctrl_type in (1, 2, 5, 6):
                    srv = config.HTTP_SERVER_REF
                    if srv is not None:
                        threading.Thread(target=srv.shutdown, daemon=True).start()
                    else:
                        threading.Thread(target=force_cleanup, daemon=True).start()
                return False

            _WIN_HANDLER_REF = HANDLER_ROUTINE(_win_ctrl_handler)
            k32 = ctypes.windll.kernel32
            k32.SetConsoleCtrlHandler.argtypes = [HANDLER_ROUTINE, wintypes.BOOL]
            k32.SetConsoleCtrlHandler.restype = wintypes.BOOL
            k32.SetConsoleCtrlHandler(_WIN_HANDLER_REF, True)
        except Exception:
            pass


def detect_lan_ips():
    """Mendeteksi alamat IPv4 LAN laptop server secara otomatis tanpa mengirim paket keluar."""
    ips = []
    for target in (("10.255.255.255", 1), ("192.168.1.1", 80), ("8.8.8.8", 80)):
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.5)
            s.connect(target)
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
        except Exception:
            pass
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and not ip.startswith("169.254.") and ip not in ips:
                ips.append(ip)
    except Exception:
        pass

    return ips


