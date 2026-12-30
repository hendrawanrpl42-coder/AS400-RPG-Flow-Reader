"""Web UI template loader & renderer (PyInstaller --onefile & offline HTML compatible)."""

import html as html_lib
import json
import re
import sys
from pathlib import Path

from . import config
from .config import APP_COPYRIGHT, APP_SHORT_TITLE


def _get_web_dir():
    """Locate the bundled web/ assets directory in both dev mode and PyInstaller --onefile."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        meipass_web = Path(sys._MEIPASS) / "rpg_flow_reader" / "web"
        if meipass_web.is_dir():
            return meipass_web
    return Path(__file__).resolve().parent / "web"


def load_web_ui_template():
    """Assemble HTML template with inline CSS & JS from rpg_flow_reader/web/."""
    web_dir = _get_web_dir()
    html_tpl = (web_dir / "index.html").read_text(encoding="utf-8")
    css_txt = (web_dir / "styles.css").read_text(encoding="utf-8")
    js_txt = (web_dir / "app.js").read_text(encoding="utf-8")
    return html_tpl.replace("__INLINE_CSS__", css_txt, 1).replace("__INLINE_JS__", js_txt, 1)


WEB_UI_TEMPLATE = load_web_ui_template()

_UI_PLACEHOLDERS = (
    "__PAGE_TITLE__",
    "__APP_SHORT_TITLE__",
    "__APP_COPYRIGHT__",
    "__FOOTER_STATUS__",
    "__SESSION_TOKEN__",
    "__OFFLINE_MODE__",
    "__IS_LOCAL_HOST__",
    "__OFFLINE_PAYLOAD__",
    "__OFFLINE_CLEAN_TXT__",
    "__OFFLINE_CLEAN_TXT_HIDE__",
    "__OFFLINE_MARKED_TXT__",
)
RE_UI_PLACEHOLDERS = re.compile("|".join(re.escape(k) for k in _UI_PLACEHOLDERS))


def render_web_ui_html(
    offline=False,
    session_token="",
    is_local=True,
    client_ip="127.0.0.1",
    payload=None,
    clean_txt="",
    clean_txt_hide="",
    marked_txt="",
):
    def safe_js_json(obj):
        return (
            json.dumps(obj, ensure_ascii=False)
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("&", "\\u0026")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029")
        )

    title = (
        f"{payload['meta']['program']} — {APP_SHORT_TITLE} (Offline)"
        if (offline and payload) else APP_SHORT_TITLE
    )
    if offline:
        footer_status = "Offline Snapshot · No AS/400 Connection"
    else:
        idle_min = max(1, int(config.SESSION_IDLE_TIMEOUT // 60))
        role_lbl = "Server Host (127.0.0.1)" if is_local else f"LAN Client ({client_ip})"
        footer_status = f"100% Read-Only · Pure-RAM · Isolated Session · {role_lbl} · Auto-Logout Idle {idle_min}m"

    replacements = {
        "__PAGE_TITLE__": html_lib.escape(title, quote=True),
        "__APP_SHORT_TITLE__": html_lib.escape(APP_SHORT_TITLE, quote=True),
        "__APP_COPYRIGHT__": html_lib.escape(APP_COPYRIGHT, quote=True),
        "__FOOTER_STATUS__": html_lib.escape(footer_status, quote=True),
        "__SESSION_TOKEN__": "" if offline else re.sub(r'[^A-Za-z0-9_=-]', '', str(session_token or "")),
        "__OFFLINE_MODE__": "true" if offline else "false",
        "__IS_LOCAL_HOST__": "true" if (not offline and is_local) else "false",
        "__OFFLINE_PAYLOAD__": safe_js_json(payload) if offline else "null",
        "__OFFLINE_CLEAN_TXT__": safe_js_json(clean_txt) if offline else '""',
        "__OFFLINE_CLEAN_TXT_HIDE__": safe_js_json(clean_txt_hide) if offline else '""',
        "__OFFLINE_MARKED_TXT__": safe_js_json(marked_txt) if offline else '""',
    }
    return RE_UI_PLACEHOLDERS.sub(lambda m: replacements[m.group(0)], WEB_UI_TEMPLATE)

