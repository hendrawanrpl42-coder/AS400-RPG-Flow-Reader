#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AS/400 RPG/CL DEAD-CODE CLEANER, FLOW READER, DS SPEC, RELASI OBJEK (SQLITE DELTA) & DIFF — MULTI-USER LAN WEB UI (v9.0)
Copyright (c) Hendrawan 2026. All rights reserved.

Fitur Utama v9.0 (Internal IBM i 7.5 Equation CBS / ARCAD / Gateway WSV Ready, Performa Tinggi & Bugfix Menyeluruh):
- PyInstaller .exe Ready:
  * Dialog Konfigurasi Windows (tkinter, fallback terminal otomatis) saat dijalankan:
    tekan Enter / klik Jalankan langsung jalan, atau ubah setting dulu lalu Enter.
  * Simpan setting terakhir ke config.json (tanpa kredensial) di sebelah file .exe/.py.
  * Simpan log aktivitas per sesi start server ke folder logs/server_YYYYMMDD_HHMMSS.txt
    di sebelah file .exe/.py (tanpa pernah mencatat password atau isi source RPG).
- Multi-User LAN (0.0.0.0, default port 8080) dengan isolasi sesi per-laptop/per-tab, HTTP/1.1 + Gzip compression, & token IP-binding.
- DSPPGMREF 1-Pass Metadata (QTEMP/TMPREF):
  * Memetakan nama file (WHFNAM) -> Record Format asli (WHRFNM) lintas library data.
  * Fallback SYSTABLES lintas library (filter library versi ARCAD) + pola nama format workfile QTEMP.
  * Menarik referensi *DTAARA, *SRVPGM, dan cross-check *PGM (termasuk QSNDDTAQ / QMHSNDPM) ke Matriks Dampak.
- Mesin Analisis 4-Pass + Pass 3B (3-Tingkat) + Qualified DS Where-Used + Fixed C Continuation + DATA-INTO/DATA-GEN + Nested DCL-DS + SAMEPOS.
- Export Lengkap (100% Pure Python Stdlib + pyodbc):
  * Clean TXT, Marked Audit TXT, Offline Viewer HTML.
  * Matriks Dampak Microsoft Excel (.xlsx) multi-sheet bergaya profesional.
  * Flow Diagram Mermaid.js (.mmd) & Draw.io (.drawio) — Call Graph & Flowchart per SR/Proc.
- UI Dinamis & Cepat (13.000+ baris):
  * Semua panel dapat digeser (drag-to-resize) + zoom khusus teks kode (A- / A+).
  * Debounced Search 180ms, Quick History 10 objek terakhir, & tombol salin daftar Unused/Warnings.
"""

import argparse
import atexit
import csv
import ctypes
import datetime
import difflib
import gzip
import html as html_lib
import fnmatch
import io
import json
import math
import os
import re
import secrets
import signal
import socket
import sqlite3
import struct
import sys
import threading
import time
import unittest
import webbrowser
import zipfile
from collections import OrderedDict, defaultdict, deque
from contextlib import contextmanager
from functools import lru_cache
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from xml.sax.saxutils import escape as xml_escape

try:
    import pyodbc
    HAS_PYODBC = True
except ImportError:
    pyodbc = None
    HAS_PYODBC = False

# ======================================================================
# METADATA & KONFIGURASI
# ======================================================================
APP_TITLE = "AS/400 RPG DEAD-CODE CLEANER & FLOW READER (FIXED / HYBRID / FULL-FREE)"
APP_SHORT_TITLE = "AS/400 RPG FLOW READER"
APP_VERSION = "1.0"
APP_COPYRIGHT = "Copyright (c) Hendrawan 2026. All rights reserved."

DEFAULT_PORT = 8080
DEFAULT_IDLE_TIMEOUT = 20 * 60          # 20 menit untuk sesi login aktif
UNAUTH_IDLE_TIMEOUT = 10 * 60           # 10 menit untuk tab belum login
REAPER_INTERVAL_SEC = 60                # cek idle tiap 60 detik
ANALYSIS_CACHE_MAX = 15                 # maks program teranalisis disimpan di RAM per sesi (LRU)
SHARED_RAM_CACHE_MAX = 120              # maks source/copybook/filemeta di RAM per sesi (LRU)
SHARED_SERVER_ANALYSIS_MAX = 40         # maks program di Shared Server RAM Cache Tim LAN (opsional)
SHARED_SERVER_RAW_MAX = 300             # maks raw source/copybook/filemeta di Shared Server RAM (opsional)
SHARED_SOURCE_CACHE_ENABLED = False     # diaktifkan via config.json / launcher / --shared-cache

SESSION_IDLE_TIMEOUT = DEFAULT_IDLE_TIMEOUT
SERVER_BIND_HOST = "0.0.0.0"

HTTP_SERVER_REF = None
_REAPER_STOP_EVENT = threading.Event()
_CLEANUP_LOCK = threading.Lock()
_CLEANUP_DONE = False
_WIN_HANDLER_REF = None

IBMI_IDENT = r"[A-Z#@$][A-Z0-9#@$_]*"
IBMI_B_L = r"(?<![A-Z0-9#@$_])"
IBMI_B_R = r"(?![A-Z0-9#@$_])"
RE_IBMI_SYSNAME = re.compile(r"^[A-Z#@$][A-Z0-9#@$_]{0,9}$")
RE_IDENT_SCAN = re.compile(rf"{IBMI_B_L}({IBMI_IDENT}){IBMI_B_R}")
RE_IN_IND = re.compile(r"\*IN([0-9]{2})\b")

# Regex penangkap atribut warna SEU (byte kontrol non-printable hasil translasi EBCDIC, termasuk \r/\n tengah baris)
RE_SEU_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\ufffd\u25a1]")
RE_SEU_CONTROL_CHARS_INLINE = re.compile(r"[\x00-\x1f\x7f-\x9f\ufffd\u25a1]")

CONN_ERROR_SQLSTATES = {"08001", "08003", "08004", "08007", "08S01", "HYT00", "HYT01"}
DRIVER_RETRY_SQLSTATES = {"IM002", "IM003", "IM004", "IM014"}

# Opcode Fixed-Format RPG III & RPG IV
FIXED_IF_OPS = {"IF", "IFEQ", "IFNE", "IFGT", "IFLT", "IFGE", "IFLE"}
FIXED_DO_OPS = {
    "DO", "DOW", "DOWEQ", "DOWNE", "DOWGT", "DOWLT", "DOWGE", "DOWLE",
    "DOU", "DOUEQ", "DOUNE", "DOUGT", "DOULT", "DOUGE", "DOULE",
}
FIXED_FOR_OPS = {"FOR", "FOR-EACH"}
FIXED_SELECT_OPS = {"SELECT", "SELEC"}
FIXED_WHEN_OPS = {
    "WHEN", "WHENEQ", "WHENNE", "WHENGT", "WHENLT", "WHENGE", "WHENLE",
    "WHEQ", "WHNE", "WHGT", "WHLT", "WHGE", "WHLE", "WHEN-IS", "WHEN-IN",
}
FIXED_CAS_OPS = {"CAS", "CASEQ", "CASNE", "CASGT", "CASLT", "CASGE", "CASLE"}
FIXED_CAB_OPS = {"CAB", "CABEQ", "CABNE", "CABGT", "CABLT", "CABGE", "CABLE"}
FIXED_ANDOR_OPS = {
    "AND", "ANDEQ", "ANDNE", "ANDGT", "ANDLT", "ANDGE", "ANDLE",
    "OR", "OREQ", "ORNE", "ORGT", "ORLT", "ORGE", "ORLE",
}
FIXED_UNCOND_JUMP_OPS = {"RETURN", "RETRN", "LEAVE", "LEAVESR", "ITER", "GOTO", "CAB"}

IO_READ_OPS = {"CHAIN", "READ", "READE", "READP", "READPE", "REDPE", "READC", "SETLL", "SETGT", "EXFMT"}
IO_WRITE_OPS = {"WRITE", "EXCEPT", "EXCPT", "EXFMT"}
IO_UPDATE_OPS = {"UPDATE", "UPDAT"}
IO_DELETE_OPS = {"DELETE", "DELET"}
IO_CTRL_OPS = {"OPEN", "CLOSE", "UNLOCK", "UNLCK", "FEOD"}
ALL_IO_OPS = IO_READ_OPS | IO_WRITE_OPS | IO_UPDATE_OPS | IO_DELETE_OPS | IO_CTRL_OPS

ALL_KNOWN_FIXED_C_OPS = (
    FIXED_IF_OPS | FIXED_DO_OPS | FIXED_FOR_OPS | FIXED_SELECT_OPS | FIXED_WHEN_OPS
    | FIXED_CAS_OPS | FIXED_CAB_OPS | FIXED_ANDOR_OPS | FIXED_UNCOND_JUMP_OPS | ALL_IO_OPS
    | {
        "ELSE", "ELSEIF", "ENDIF", "ENDDO", "ENDFOR", "ENDSL", "END", "ENDCS",
        "OTHER", "MONITOR", "ON-ERROR", "ON-EXCP", "ENDMON", "ON-EXIT",
        "BEGSR", "ENDSR", "EXSR", "TAG", "EVAL", "EVALR", "EVAL-CORR",
        "CALL", "CALLP", "CALLB", "PARM", "PLIST", "KLIST", "KFLD",
        "MOVE", "MOVEL", "MOVEA", "Z-ADD", "Z-SUB", "ADD", "SUB", "MULT", "DIV", "MVR", "XFOOT",
        "CLEAR", "RESET", "SETON", "SETOF", "COMMIT", "COMIT", "ROLBK", "DEFN",
        "SORTA", "LOOKUP", "SCAN", "CHECK", "CHECKR", "SUBST", "CAT", "XLATE",
        "TEST", "TESTN", "TESTB", "TESTZ", "TIME",
        "DSPLY", "DUMP", "IN", "OUT", "OCCUR", "ALLOC", "REALLOC", "DEALLOC",
        "COMP", "BITON", "BITOF", "ADDDUR", "SUBDUR", "EXTRCT", "NEXT", "POST", "REL",
        "ACQ", "SHTDN", "XML-INTO", "XML-SAX", "DATA-INTO", "DATA-GEN",
    }
)

RPG_KEYWORDS_NON_VAR = ALL_KNOWN_FIXED_C_OPS | {
    "AND", "OR", "NOT", "TO", "BY", "DOWNTO", "IN", "ON", "OFF",
    "DCL-S", "DCL-C", "DCL-DS", "END-DS", "DCL-F", "DCL-PR", "END-PR",
    "DCL-PI", "END-PI", "DCL-PROC", "END-PROC", "CTL-OPT", "EXEC", "SQL",
    "CHAR", "VARCHAR", "PACKED", "ZONED", "INT", "UNS", "IND", "DATE", "TIME",
    "TIMESTAMP", "POINTER", "OBJECT", "FLOAT", "BINDEC", "GRAPH", "UCS2",
    "CONST", "VALUE", "OPTIONS", "NOPASS", "OMIT", "VARSIZE", "STRING",
    "INZ", "DIM", "OCCURS", "QUALIFIED", "TEMPLATE", "BASED", "OVERLAY", "POS", "SAMEPOS",
    "LIKE", "LIKEDS", "LIKEREC", "EXTNAME", "EXTPGM", "EXTPROC", "EXTFILE", "EXTDESC",
    "EXTMBR", "USROPN", "KEYED", "USAGE", "DISK", "WORKSTN", "PRINTER",
    "SPECIAL", "RENAME", "PREFIX", "INFDS", "INFSR", "INDDS", "STATIC",
    "EXPORT", "IMPORT", "PSDS", "SDS", "DTAARA", "NOOPT", "CCSID",
    "SELECT", "FROM", "WHERE", "INTO", "VALUES", "SET", "ORDER", "GROUP",
    "JOIN", "INNER", "LEFT", "RIGHT", "OUTER", "FETCH", "DECLARE", "CURSOR",
    "FOR", "AS", "IS", "NULL", "CASE", "WHEN", "THEN", "ELSE", "END", "WITH",
}

RE_FREE_LEADING_KW = re.compile(
    rf"^(?:DCL-|END-|CTL-OPT{IBMI_B_R}|EXEC\s+SQL{IBMI_B_R}|DATA-INTO{IBMI_B_R}|DATA-GEN{IBMI_B_R}|XML-INTO{IBMI_B_R}|XML-SAX{IBMI_B_R}|"
    rf"MONITOR{IBMI_B_R}|ON-ERROR{IBMI_B_R}|ON-EXCP{IBMI_B_R}|ON-EXIT{IBMI_B_R}|SELECT{IBMI_B_R}|WHEN{IBMI_B_R}|WHEN-IS{IBMI_B_R}|WHEN-IN{IBMI_B_R}|OTHER{IBMI_B_R}|"
    rf"IF{IBMI_B_R}|ELSEIF{IBMI_B_R}|ELSE{IBMI_B_R}|ENDIF{IBMI_B_R}|DOW{IBMI_B_R}|DOU{IBMI_B_R}|FOR{IBMI_B_R}|FOR-EACH{IBMI_B_R}|ENDDO{IBMI_B_R}|ENDFOR{IBMI_B_R}|"
    rf"ENDMON{IBMI_B_R}|ENDSL{IBMI_B_R}|BEGSR{IBMI_B_R}|ENDSR{IBMI_B_R}|EXSR{IBMI_B_R}|RETURN{IBMI_B_R}|LEAVE{IBMI_B_R}|LEAVESR{IBMI_B_R}|ITER{IBMI_B_R}|"
    rf"CLEAR{IBMI_B_R}|RESET{IBMI_B_R}|EVAL{IBMI_B_R}|EVALR{IBMI_B_R}|EVAL-CORR{IBMI_B_R}|CALLP{IBMI_B_R}|"
    rf"CHAIN{IBMI_B_R}|READ[EPC]?{IBMI_B_R}|READPE{IBMI_B_R}|SETLL{IBMI_B_R}|SETGT{IBMI_B_R}|WRITE{IBMI_B_R}|UPDATE{IBMI_B_R}|DELETE{IBMI_B_R}|"
    rf"EXFMT{IBMI_B_R}|OPEN{IBMI_B_R}|CLOSE{IBMI_B_R}|COMMIT{IBMI_B_R}|ROLBK{IBMI_B_R}|DSPLY{IBMI_B_R}|DUMP{IBMI_B_R}|IN{IBMI_B_R}|OUT{IBMI_B_R}|UNLOCK{IBMI_B_R}|SORTA{IBMI_B_R})"
)

SYSTEM_PROTECTED_SR = {"*INZSR", "*PSSR", "INZSR", "PSSR"}


# ======================================================================
# MANAJEMEN MULTI-SESI (ISOLASI PER-KLIEN / PER-LAPTOP)
# ======================================================================
DEFAULT_CONFIG = {
    "local_only": False,
    "port": DEFAULT_PORT,
    "idle_timeout": 20,
    "open_browser": True,
    "shared_source_cache": False,
    "lib_presets": [],
}

_CONFIG_LOCK = threading.RLock()

_LOG_LOCK = threading.Lock()
_LOG_FILE_HANDLE = None
_LOG_FILE_PATH = ""

IBM_SRVPGM_RUNTIME_PREFIXES = ("QRNX", "QLE", "QC2", "QYP", "QTQ", "QWT", "QMH", "QSN", "QDB")
IBM_PGM_RUNTIME_PREFIXES = ("QRNX", "QLE", "QC2", "QYP", "QTQ")
IBM_SYSTEM_RUNTIME_PREFIXES = IBM_SRVPGM_RUNTIME_PREFIXES


def get_app_base_dir():
    """Mendapatkan folder dasar aplikasi (sebelah .exe jika PyInstaller frozen, atau sebelah .py)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def get_config_path(base_dir=None):
    return os.path.join(base_dir or get_app_base_dir(), "config.json")


def _sanitize_lib_presets(raw_list):
    out = []
    seen = set()
    if not isinstance(raw_list, list):
        return out
    for it in raw_list:
        if not isinstance(it, dict):
            continue
        nm = str(it.get("name") or "").strip()[:32]
        raw_libs = str(it.get("libs") or it.get("libraries") or "").strip().upper()
        libs_clean = ", ".join(dict.fromkeys([x.strip().upper() for x in raw_libs.split(",") if x.strip()]))
        if not nm or not libs_clean:
            continue
        k = nm.upper()
        if k in seen:
            continue
        seen.add(k)
        out.append({
            "id": str(it.get("id") or secrets.token_hex(4))[:16],
            "name": nm,
            "libs": libs_clean,
        })
    return out


def load_app_config(base_dir=None):
    cfg = dict(DEFAULT_CONFIG)
    cfg["lib_presets"] = []
    path = get_config_path(base_dir)
    with _CONFIG_LOCK:
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                if isinstance(raw, dict):
                    if isinstance(raw.get("local_only"), bool):
                        cfg["local_only"] = raw["local_only"]
                    if isinstance(raw.get("port"), int) and not isinstance(raw.get("port"), bool) and 0 <= raw["port"] <= 65535:
                        cfg["port"] = raw["port"]
                    if isinstance(raw.get("idle_timeout"), int) and not isinstance(raw.get("idle_timeout"), bool) and 1 <= raw["idle_timeout"] <= 1440:
                        cfg["idle_timeout"] = raw["idle_timeout"]
                    if isinstance(raw.get("open_browser"), bool):
                        cfg["open_browser"] = raw["open_browser"]
                    if isinstance(raw.get("shared_source_cache"), bool):
                        cfg["shared_source_cache"] = raw["shared_source_cache"]
                    cfg["lib_presets"] = _sanitize_lib_presets(raw.get("lib_presets"))
            except Exception:
                pass
    return cfg


def save_app_config(cfg, base_dir=None):
    """Simpan konfigurasi server + Quick Chips preset secara atomik ke config.json (tanpa kredensial)."""
    path = get_config_path(base_dir)
    with _CONFIG_LOCK:
        existing_presets = []
        if "lib_presets" not in cfg and os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    existing_presets = _sanitize_lib_presets(json.load(f).get("lib_presets"))
            except Exception:
                pass
        safe_cfg = {
            "local_only": bool(cfg.get("local_only", False)),
            "port": int(cfg.get("port", DEFAULT_PORT)),
            "idle_timeout": max(1, int(cfg.get("idle_timeout", 20))),
            "open_browser": bool(cfg.get("open_browser", True)),
            "shared_source_cache": bool(cfg.get("shared_source_cache", False)),
            "lib_presets": _sanitize_lib_presets(cfg.get("lib_presets", existing_presets)),
        }
        tmp_path = path + ".tmp"
        try:
            dir_n = os.path.dirname(path)
            if dir_n:
                os.makedirs(dir_n, exist_ok=True)
            with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
                json.dump(safe_cfg, f, indent=2, ensure_ascii=False)
                f.write("\n")
            os.replace(tmp_path, path)
            return True
        except Exception:
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except Exception:
                pass
            return False


def upsert_lib_preset(name, libs_str, base_dir=None):
    from .utils import is_valid_ibmi_sysname
    clean_name = str(name or "").strip()[:32]
    libs_parts = list(dict.fromkeys([x.strip().upper() for x in str(libs_str or "").split(",") if x.strip()]))
    if not clean_name:
        raise ValueError("Nama preset wajib diisi.")
    if not libs_parts:
        raise ValueError("Daftar library preset wajib diisi.")
    invalid = [lb for lb in libs_parts if not is_valid_ibmi_sysname(lb)]
    if invalid:
        raise ValueError(f"Nama library tidak valid (maks 10 char IBM i): {', '.join(invalid)}")
    libs_clean = ", ".join(libs_parts)
    with _CONFIG_LOCK:
        cfg = load_app_config(base_dir)
        presets = list(cfg.get("lib_presets") or [])
        updated = False
        for p in presets:
            if p["name"].upper() == clean_name.upper():
                p["name"] = clean_name
                p["libs"] = libs_clean
                updated = True
                break
        if not updated:
            presets.append({"id": secrets.token_hex(4), "name": clean_name, "libs": libs_clean})
        cfg["lib_presets"] = presets
        save_app_config(cfg, base_dir)
        return presets


def delete_lib_preset(preset_id_or_name, base_dir=None):
    key = str(preset_id_or_name or "").strip().upper()
    with _CONFIG_LOCK:
        cfg = load_app_config(base_dir)
        cfg["lib_presets"] = [
            p for p in (cfg.get("lib_presets") or [])
            if p.get("id", "").upper() != key and p.get("name", "").upper() != key
        ]
        save_app_config(cfg, base_dir)
        return cfg["lib_presets"]


def init_session_logger(base_dir=None):
    """Membuka 1 file log sesi baru di folder logs/ sebelah .exe / .py."""
    global _LOG_FILE_HANDLE, _LOG_FILE_PATH
    with _LOG_LOCK:
        if _LOG_FILE_HANDLE is not None:
            return _LOG_FILE_PATH
        logs_dir = os.path.join(base_dir or get_app_base_dir(), "logs")
        try:
            os.makedirs(logs_dir, exist_ok=True)
            stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            log_path = os.path.join(logs_dir, f"server_{stamp}.txt")
            fh = open(log_path, "a", encoding="utf-8", newline="\n")
            _LOG_FILE_HANDLE = fh
            _LOG_FILE_PATH = log_path
            fh.write("=" * 82 + "\n")
            fh.write(f" {APP_TITLE}\n")
            fh.write(f" {APP_COPYRIGHT}\n")
            fh.write(f" Sesi Server Dimulai : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            fh.write("=" * 82 + "\n")
            fh.flush()
            return log_path
        except Exception:
            _LOG_FILE_HANDLE = None
            _LOG_FILE_PATH = ""
            return ""


def close_session_logger():
    global _LOG_FILE_HANDLE
    with _LOG_LOCK:
        fh = _LOG_FILE_HANDLE
        _LOG_FILE_HANDLE = None
        if fh is not None:
            try:
                fh.write(f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [STOP] Sesi server ditutup dengan bersih.\n")
                fh.flush()
                fh.close()
            except Exception:
                pass


def is_localhost_ip(ip_addr):
    return ip_addr in ("127.0.0.1", "::1", "localhost")


def _log_server(msg):
    now = datetime.datetime.now()
    ts_short = now.strftime("%H:%M:%S")
    ts_full = now.strftime("%Y-%m-%d %H:%M:%S")
    if sys.stdout is not None:
        try:
            print(f"[{ts_short}] {msg}", flush=True)
        except Exception:
            pass
    with _LOG_LOCK:
        if _LOG_FILE_HANDLE is not None:
            try:
                _LOG_FILE_HANDLE.write(f"[{ts_full}] {msg}\n")
                _LOG_FILE_HANDLE.flush()
            except Exception:
                pass


def _show_launcher_terminal(cfg, base_dir):
    """Fallback launcher interaktif di terminal jika tkinter tidak tersedia."""
    if sys.stdin is None or not getattr(sys.stdin, "isatty", lambda: False)():
        return True, dict(cfg)
    mode_lbl = "Localhost Only (127.0.0.1)" if cfg["local_only"] else "Multi-User LAN (0.0.0.0)"
    br_lbl = "Ya" if cfg["open_browser"] else "Tidak"
    print("=" * 72)
    print(f"  {APP_SHORT_TITLE} — KONFIGURASI START SERVER")
    print("=" * 72)
    print(f"  Mode Jaringan     : {mode_lbl}")
    print(f"  Port HTTP         : {cfg['port']}")
    print(f"  Auto-Logout Idle  : {cfg['idle_timeout']} menit")
    sh_lbl = "Aktif (Tim LAN)" if cfg.get("shared_source_cache") else "Nonaktif (Per-User)"
    print(f"  Buka Browser      : {br_lbl}")
    print(f"  Shared RAM Source : {sh_lbl}")
    print(f"  File Config       : {get_config_path(base_dir)}")
    print(f"  Folder Log Sesi   : {os.path.join(base_dir, 'logs')}")
    print("-" * 72)
    try:
        ans = input("  Tekan [Enter] langsung jalan, ketik 'U' ubah setting, atau 'Q' batal: ").strip().upper()
    except (EOFError, KeyboardInterrupt):
        return False, cfg
    if ans == "Q":
        return False, cfg
    if ans != "U":
        return True, dict(cfg)

    new_cfg = dict(cfg)
    try:
        m_in = input(f"  Mode (1=LAN 0.0.0.0, 2=Localhost) [{'2' if cfg['local_only'] else '1'}]: ").strip()
        if m_in == "1":
            new_cfg["local_only"] = False
        elif m_in == "2":
            new_cfg["local_only"] = True

        p_in = input(f"  Port HTTP (0-65535) [{cfg['port']}]: ").strip()
        if p_in:
            pv = int(p_in)
            if 0 <= pv <= 65535:
                new_cfg["port"] = pv

        t_in = input(f"  Auto-Logout Idle (menit) [{cfg['idle_timeout']}]: ").strip()
        if t_in:
            tv = int(t_in)
            if 1 <= tv <= 1440:
                new_cfg["idle_timeout"] = tv

        b_in = input(f"  Buka Browser Otomatis (Y/N) [{'Y' if cfg['open_browser'] else 'N'}]: ").strip().upper()
        if b_in in ("Y", "YES", "1"):
            new_cfg["open_browser"] = True
        elif b_in in ("N", "NO", "0"):
            new_cfg["open_browser"] = False

        s_in = input(f"  Shared RAM Source untuk Tim LAN (Y/N) [{'Y' if cfg.get('shared_source_cache') else 'N'}]: ").strip().upper()
        if s_in in ("Y", "YES", "1"):
            new_cfg["shared_source_cache"] = True
        elif s_in in ("N", "NO", "0"):
            new_cfg["shared_source_cache"] = False
    except (ValueError, EOFError, KeyboardInterrupt):
        pass
    return True, new_cfg


def show_launcher_dialog(cfg, base_dir):
    """
    Dialog konfigurasi Windows (tkinter) saat .exe / skrip dijalankan.
    Tekan Enter atau klik 'Jalankan Server' untuk langsung mulai; otomatis fallback ke terminal jika tkinter gagal.
    """
    try:
        import tkinter as tk
        from tkinter import messagebox
    except Exception:
        return _show_launcher_terminal(cfg, base_dir)

    try:
        root = tk.Tk()
    except Exception:
        return _show_launcher_terminal(cfg, base_dir)

    result = {"ok": False, "cfg": dict(cfg)}

    root.title(f"{APP_SHORT_TITLE} — Konfigurasi Server")
    root.resizable(False, False)
    bg_dark = "#111720"
    bg_card = "#18212e"
    fg_main = "#e2e8f0"
    fg_muted = "#94a3b8"
    accent = "#38bdf8"
    root.configure(bg=bg_dark)

    # Pusatkan jendela di layar
    win_w, win_h = 485, 390
    try:
        sw = root.winfo_screenwidth()
        sh = root.winfo_screenheight()
        root.geometry(f"{win_w}x{win_h}+{(sw - win_w) // 2}+{(sh - win_h) // 2}")
    except Exception:
        root.geometry(f"{win_w}x{win_h}")

    frm = tk.Frame(root, bg=bg_dark, padx=20, pady=16)
    frm.pack(fill="both", expand=True)

    tk.Label(
        frm, text=APP_SHORT_TITLE, font=("Segoe UI", 12, "bold"),
        bg=bg_dark, fg=accent, anchor="w"
    ).pack(fill="x")
    tk.Label(
        frm, text="Tekan Enter langsung jalan dengan setting terakhir, atau ubah dulu di bawah ini.",
        font=("Segoe UI", 9), bg=bg_dark, fg=fg_muted, anchor="w"
    ).pack(fill="x", pady=(2, 12))

    card = tk.Frame(frm, bg=bg_card, padx=14, pady=12, highlightbackground="#263347", highlightthickness=1)
    card.pack(fill="x")

    # Mode Jaringan
    tk.Label(card, text="Mode Jaringan:", font=("Segoe UI", 9, "bold"), bg=bg_card, fg=fg_main).grid(row=0, column=0, sticky="w", pady=5)
    mode_var = tk.StringVar(value="local" if cfg["local_only"] else "lan")
    mode_fr = tk.Frame(card, bg=bg_card)
    mode_fr.grid(row=0, column=1, sticky="w", pady=5, padx=(10, 0))
    tk.Radiobutton(
        mode_fr, text="Multi-User LAN (0.0.0.0)", variable=mode_var, value="lan",
        bg=bg_card, fg=fg_main, selectcolor=bg_dark, activebackground=bg_card, activeforeground=accent,
        font=("Segoe UI", 9)
    ).pack(anchor="w")
    tk.Radiobutton(
        mode_fr, text="Localhost Only (127.0.0.1)", variable=mode_var, value="local",
        bg=bg_card, fg=fg_main, selectcolor=bg_dark, activebackground=bg_card, activeforeground=accent,
        font=("Segoe UI", 9)
    ).pack(anchor="w")

    # Port HTTP
    tk.Label(card, text="Port HTTP:", font=("Segoe UI", 9, "bold"), bg=bg_card, fg=fg_main).grid(row=1, column=0, sticky="w", pady=6)
    port_var = tk.StringVar(value=str(cfg["port"]))
    ent_port = tk.Entry(card, textvariable=port_var, width=14, font=("Consolas", 10), bg="#0c1118", fg=fg_main, insertbackground=fg_main, relief="flat")
    ent_port.grid(row=1, column=1, sticky="w", pady=6, padx=(10, 0), ipady=3)

    # Idle Timeout
    tk.Label(card, text="Idle Auto-Logout (minutes):", font=("Segoe UI", 9, "bold"), bg=bg_card, fg=fg_main).grid(row=2, column=0, sticky="w", pady=6)
    idle_var = tk.StringVar(value=str(cfg["idle_timeout"]))
    ent_idle = tk.Entry(card, textvariable=idle_var, width=14, font=("Consolas", 10), bg="#0c1118", fg=fg_main, insertbackground=fg_main, relief="flat")
    ent_idle.grid(row=2, column=1, sticky="w", pady=6, padx=(10, 0), ipady=3)

    # Auto open browser
    browser_var = tk.BooleanVar(value=bool(cfg["open_browser"]))
    tk.Checkbutton(
        card, text="Buka browser otomatis setelah server aktif", variable=browser_var,
        bg=bg_card, fg=fg_main, selectcolor=bg_dark, activebackground=bg_card, activeforeground=accent,
        font=("Segoe UI", 9)
    ).grid(row=3, column=0, columnspan=2, sticky="w", pady=(8, 2))

    # Shared Server RAM Cache (opsional 1 Tim LAN)
    shared_ram_var = tk.BooleanVar(value=bool(cfg.get("shared_source_cache", False)))
    tk.Checkbutton(
        card, text="Shared RAM Cache source untuk 1 Tim LAN (hak akses library sama)", variable=shared_ram_var,
        bg=bg_card, fg=fg_main, selectcolor=bg_dark, activebackground=bg_card, activeforeground=accent,
        font=("Segoe UI", 9)
    ).grid(row=4, column=0, columnspan=2, sticky="w", pady=(2, 2))

    # Info path config & logs
    info_txt = "Config : config.json (disimpan otomatis)   |   Log Sesi : logs\\server_*.txt"
    tk.Label(frm, text=info_txt, font=("Segoe UI", 8), bg=bg_dark, fg=fg_muted, anchor="w").pack(fill="x", pady=(10, 8))

    btn_row = tk.Frame(frm, bg=bg_dark)
    btn_row.pack(fill="x", pady=(4, 0))

    def on_start(event=None):
        try:
            p_val = int(port_var.get().strip())
            if not (0 <= p_val <= 65535):
                raise ValueError("Port harus antara 0 sampai 65535.")
            i_val = int(idle_var.get().strip())
            if not (1 <= i_val <= 1440):
                raise ValueError("Idle timeout harus antara 1 sampai 1440 menit.")
        except ValueError as err:
            messagebox.showerror("Input Tidak Valid", str(err), parent=root)
            return
        result["ok"] = True
        result["cfg"] = {
            "local_only": (mode_var.get() == "local"),
            "port": p_val,
            "idle_timeout": i_val,
            "open_browser": bool(browser_var.get()),
            "shared_source_cache": bool(shared_ram_var.get()),
        }
        root.destroy()

    def on_cancel(event=None):
        result["ok"] = False
        root.destroy()

    btn_start = tk.Button(
        btn_row, text="▶ Jalankan Server  (Enter)", command=on_start,
        bg="#0284c7", fg="#ffffff", activebackground="#38bdf8", activeforeground="#ffffff",
        font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=6, cursor="hand2"
    )
    btn_start.pack(side="right")

    btn_cancel = tk.Button(
        btn_row, text="Batal  (Esc)", command=on_cancel,
        bg="#1e293b", fg=fg_main, activebackground="#334155", activeforeground=fg_main,
        font=("Segoe UI", 9), relief="flat", padx=12, pady=6, cursor="hand2"
    )
    btn_cancel.pack(side="right", padx=(0, 8))

    root.bind("<Return>", on_start)
    root.bind("<KP_Enter>", on_start)
    root.bind("<Escape>", on_cancel)
    root.protocol("WM_DELETE_WINDOW", on_cancel)
    root.lift()
    try:
        root.attributes("-topmost", True)
        root.after(200, lambda: root.attributes("-topmost", False))
    except Exception:
        pass
    btn_start.focus_set()
    root.mainloop()
    return result["ok"], result["cfg"]



