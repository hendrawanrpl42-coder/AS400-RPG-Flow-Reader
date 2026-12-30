"""Basic string sanitization, IBM i identifier validation, and filename helpers."""

import re
from .config import RE_IBMI_SYSNAME, RE_SEU_CONTROL_CHARS_INLINE

# ======================================================================
# HELPER DASAR & VALIDASI
# ======================================================================
def clean_val(val):
    if val is None:
        return ""
    if isinstance(val, (bytes, bytearray)):
        val = val.decode("utf-8", errors="replace")
    return str(val).replace("\x00", "").strip().upper()


def clean_text(val):
    """
    Sanitasi teks:
    Mengganti karakter non-printable / atribut warna SEU (□) dan byte kontrol tengah baris
    menjadi 1 spasi agar posisi kolom Fixed-Format tidak bergeser satu karakter pun.
    """
    if val is None:
        return ""
    if isinstance(val, (bytes, bytearray)):
        val = val.decode("utf-8", errors="replace")
    val_str = str(val).rstrip("\r\n")
    return RE_SEU_CONTROL_CHARS_INLINE.sub(" ", val_str)


def build_export_filename(prog_label_or_lib, prog_name="", info_tag="", ext="txt"):
    """
    Membentuk nama file export baku berawalan LIB.PROGRAM.<info>.<ext>.
    Contoh: PGMLIB.MYPGM.DS1.xlsx, PGMLIB.MYPGM.clean.txt, DATALIB.GFPF.relasi.xlsx.
    """
    def _seg(val, to_upper=True):
        raw_s = str(val or "").strip()
        if to_upper:
            raw_s = raw_s.upper()
        s = re.sub(r"[^A-Za-z0-9_#-]+", "_", raw_s).strip("_.")
        return s

    lib_s = ""
    pgm_s = ""
    raw_first = str(prog_label_or_lib or "").strip()
    if "/" in raw_first and not prog_name:
        lb_p, pg_p = raw_first.split("/", 1)
        lib_s = _seg(lb_p, True) if not lb_p.strip().startswith("*") else ""
        pgm_s = _seg(pg_p, True)
    elif prog_name:
        lib_s = _seg(raw_first, True) if (raw_first and not raw_first.startswith("*")) else ""
        pgm_s = _seg(prog_name, True)
    else:
        pgm_s = _seg(raw_first, True)

    parts = []
    if lib_s:
        parts.append(lib_s)
    parts.append(pgm_s or "RPGSRC")
    info_s = _seg(info_tag, False)
    if info_s:
        parts.append(info_s)
    ext_s = str(ext or "txt").lstrip(".").lower()
    return ".".join(parts) + (f".{ext_s}" if ext_s else "")


def is_valid_ibmi_sysname(name):
    return bool(RE_IBMI_SYSNAME.match(clean_val(name)))


def sanitize_sysname(name):
    nm = clean_val(name)
    return nm if is_valid_ibmi_sysname(nm) else ""


def _strip_rpg_string_literals(text):
    """Hapus isi string literal '...' agar kata di dalam kutipan tidak terbaca sebagai nama variabel/file."""
    if not text or "'" not in text:
        return text or ""
    out = []
    in_q = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'":
            if in_q and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            in_q = not in_q
            out.append(" ")
        elif not in_q:
            out.append(ch)
        else:
            out.append(" ")
        i += 1
    return "".join(out)


