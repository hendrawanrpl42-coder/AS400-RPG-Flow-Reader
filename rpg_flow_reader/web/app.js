(() => {
  "use strict";

  const SESSION_TOKEN = "__SESSION_TOKEN__";
  const OFFLINE_MODE = __OFFLINE_MODE__;
  const IS_LOCAL_HOST = __IS_LOCAL_HOST__;
  const EMBEDDED_PAYLOAD = __OFFLINE_PAYLOAD__;
  const EMBEDDED_CLEAN_TXT = __OFFLINE_CLEAN_TXT__;
  const EMBEDDED_CLEAN_TXT_HIDE = __OFFLINE_CLEAN_TXT_HIDE__;
  const EMBEDDED_MARKED_TXT = __OFFLINE_MARKED_TXT__;

  const state = {
    connected: false,
    payload: null,
    tab: "clean",
    rightTab: "block",
    impactTab: "crud",
    selectedBlockId: "",
    selectedLineIdx: -1,
    wuVarName: "",
    hideUnused: false,
    hideDecl: false,
    hideAuditBanners: false,
    focusBlockId: "",
    railCollapsed: false,
    showOutline: true,
    showInspector: true,
    railWidth: 210,
    outlineWidth: 245,
    inspectorWidth: 285,
    codeFontSize: 13,
    collapsedBlocks: new Set(),
    jumpHistory: [],
    progHistory: [],
    progMemCache: new Map(),
    progCacheMax: 15,
    activeCacheKey: "",
    jobLibl: [],
    libPresets: [],
    searchQuery: "",
    searchHits: [],
    searchPos: -1,
    searchFilterMode: false,
    rowMap: new Map(),
    lineSearchText: new Map(),
    srMap: new Map(),
    procMap: new Map(),
    highlightedIdxs: [],
    activeSyncPromise: null,
    reqSeq: { analyze: 0, dsResolve: 0, diagram: 0, relAnalyze: 0, relTree: 0, diff: 0 },
  };
  const activeAbortCtrls = new Map();

  const $ = (id) => document.getElementById(id);

  function setProcessStatus(msg, level) {
    const bar = $("proc-status-bar");
    const txt = $("proc-status-text");
    const clr = $("proc-status-clear");
    if (!bar || !txt) return;
    bar.classList.remove("is-busy", "is-ok", "is-error");
    if (level === "busy") bar.classList.add("is-busy");
    else if (level === "error") bar.classList.add("is-error");
    else if (level === "ok") bar.classList.add("is-ok");
    txt.textContent = msg || "Siap.";
    if (clr) clr.style.display = (level === "error") ? "inline-flex" : "none";
  }

  function _inferStatusLevel(msg) {
    const low = String(msg || "").toLowerCase();
    return (low.includes("gagal") || low.includes("error") || low.includes("tidak ditemukan") || low.includes("kadaluarsa") || low.includes("terputus") || low.includes("tidak valid") || low.includes("masukkan"))
      ? "error"
      : "ok";
  }

  function setModalStatus(modalEl, msg, level) {
    if (!modalEl) return;
    const bar = modalEl.querySelector("[data-modal-status]");
    if (!bar) return;
    const txt = bar.querySelector(".modal-status-text");
    bar.classList.remove("is-busy", "is-ok", "is-error");
    if (!msg) {
      bar.style.display = "none";
      return;
    }
    if (level === "busy") bar.classList.add("is-busy");
    else if (level === "error") bar.classList.add("is-error");
    else if (level === "ok") bar.classList.add("is-ok");
    if (txt) txt.textContent = msg;
    bar.style.display = "flex";
  }

  document.querySelectorAll("[data-modal-status] .proc-status-clear").forEach((btn) => {
    btn.addEventListener("click", () => {
      const bar = btn.closest("[data-modal-status]");
      if (bar) bar.style.display = "none";
    });
  });

  let toastTimer = null;
  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
    const openModal = document.querySelector(".modal-backdrop.open [data-modal-status]")?.closest(".modal-backdrop");
    if (openModal) {
      setModalStatus(openModal, msg, _inferStatusLevel(msg));
    }
  }
  if ($("proc-status-clear")) {
    $("proc-status-clear").addEventListener("click", () => setProcessStatus("Siap.", ""));
  }

  function escHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  async function copyTextSafe(text, okMsg) {
    if (!text) return;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        showToast(okMsg || "Disalin ke clipboard.");
        return;
      }
    } catch (_) {}
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.top = "-9999px";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      showToast(ok ? (okMsg || "Disalin ke clipboard.") : "Gagal menyalin ke clipboard.");
    } catch (_) {
      showToast("Gagal menyalin ke clipboard.");
    }
  }

  async function apiFetch(path, options = {}) {
    const abortKey = options.abortKey || "";
    const skipAuthHandle = !!options.skipAuthHandle;
    const fetchOpts = Object.assign({}, options);
    delete fetchOpts.abortKey;
    delete fetchOpts.skipAuthHandle;

    let ctrl = null;
    if (abortKey && typeof AbortController !== "undefined") {
      const prevCtrl = activeAbortCtrls.get(abortKey);
      if (prevCtrl) {
        try { prevCtrl.abort(); } catch (_) {}
      }
      ctrl = new AbortController();
      activeAbortCtrls.set(abortKey, ctrl);
      fetchOpts.signal = ctrl.signal;
    }

    const headers = Object.assign({ "X-Session-Token": SESSION_TOKEN }, fetchOpts.headers || {});
    let res;
    try {
      res = await fetch(path, Object.assign({}, fetchOpts, { headers, cache: "no-store" }));
    } catch (netErr) {
      if (netErr && netErr.name === "AbortError") {
        return { ok: false, status: 0, aborted: true, data: { ok: false, error: "Request dibatalkan." } };
      }
      return {
        ok: false,
        status: 0,
        networkError: true,
        data: { ok: false, error: `Koneksi ke server lokal terputus: ${netErr && netErr.message ? netErr.message : netErr}` },
      };
    } finally {
      if (ctrl && activeAbortCtrls.get(abortKey) === ctrl) {
        activeAbortCtrls.delete(abortKey);
      }
    }

    const contentType = (res.headers.get("content-type") || "").toLowerCase();
    if (contentType.includes("application/json")) {
      try {
        const data = await res.json();
        if (!res.ok && !skipAuthHandle && data) {
          if (res.status === 403 && data.session_expired && typeof handleSessionExpired === "function") {
            handleSessionExpired(data.error || "Sesi kadaluarsa (idle timeout). Silakan muat ulang halaman (F5).");
          } else if (data.connection_lost && typeof updateConnUI === "function") {
            state.progMemCache.clear();
            state.activeCacheKey = "";
            if (typeof updateRamCacheBadge === "function") updateRamCacheBadge();
            if (typeof stopRelSyncPolling === "function") stopRelSyncPolling();
            updateConnUI({ connected: false });
          }
        }
        return { ok: res.ok, status: res.status, data };
      } catch (_) {
        return { ok: false, status: res.status, data: { ok: false, error: "Respons JSON dari server tidak valid." } };
      }
    }
    if (!res.ok) {
      const rawTxt = await res.text().catch(() => "");
      return {
        ok: false,
        status: res.status,
        data: { ok: false, error: rawTxt.trim().slice(0, 180) || `Server mengembalikan HTTP ${res.status}` },
      };
    }
    return { ok: true, status: res.status, res };
  }

  const KW_CTRL = new Set([
    "IF","IFEQ","IFNE","IFGT","IFLT","IFGE","IFLE","ELSE","ELSEIF","ENDIF","THEN",
    "SELECT","SELEC","WHEN","WHENEQ","WHENNE","WHENGT","WHENLT","WHENGE","WHENLE",
    "WHEQ","WHNE","WHGT","WHLT","WHGE","WHLE","WHEN-IS","WHEN-IN","OTHER","OTHERWISE","ENDSL","ENDSELECT",
    "MONITOR","MONMSG","ON-ERROR","ON-EXCP","ENDMON","CAS","CASEQ","CASNE","CASGT","CASLT","CASGE","CASLE","ENDCS","END"
  ]);
  const KW_LOOP = new Set([
    "DO","DOW","DOWEQ","DOWNE","DOWGT","DOWLT","DOWGE","DOWLE","DOWHILE","DOUNTIL","DOFOR",
    "DOU","DOUEQ","DOUNE","DOUGT","DOULT","DOUGE","DOULE","ENDDO","FOR","FOR-EACH","ENDFOR"
  ]);
  const KW_ROUTINE = new Set([
    "BEGSR","ENDSR","EXSR","SUBR","ENDSUBR","CALLSUBR","PGM","ENDPGM","DCL","DCLF","CHGVAR","SBMJOB",
    "DCL-PROC","END-PROC","DCL-PI","END-PI","DCL-PR","END-PR","DCL-DS","END-DS","DCL-S","DCL-C","DCL-F","CTL-OPT","CALL","CALLP","CALLB","CALLPRC"
  ]);
  const KW_IO = new Set([
    "CHAIN","READ","READE","READP","READPE","READC","SETLL","SETGT","WRITE","UPDATE","DELETE","EXFMT","OPEN","CLOSE","COMMIT","ROLBK","UNLOCK","FEOD","EXCEPT",
    "OVRDBF","DLTOVR","OPNQRYF","CLOF","RCVF","SNDF","SNDRCVF","CPYF","CLRPFM","DLTF","RTVDTAARA","CHGDTAARA","RUNSQL"
  ]);
  const KW_JUMP = new Set(["RETURN","RETRN","RTNSUBR","LEAVE","ITER","ITERATE","GOTO","CAB","CABEQ","CABNE","CABGT","CABLT","CABGE","CABLE"]);
  const KW_SQL = new Set(["EXEC","SQL","END-EXEC","SELECT","FROM","WHERE","INTO","VALUES","FETCH","CURSOR","DECLARE","ORDER","GROUP","JOIN","INNER","LEFT"]);

  const TOKEN_RE = /('(?:''|[^'])*')|(\%[A-Za-z0-9_]+)|(\*[A-Za-z0-9_]+)|(\/[A-Za-z][A-Za-z0-9-]*)|(&[A-Za-z#@$][A-Za-z0-9#@$_]*)|([A-Za-z#@$][A-Za-z0-9#@$_-]*)/g;

  function highlightCode(text, line) {
    if (!text) return "";
    const srCalls = new Set((line.calls_sr || []).map(x => x.toUpperCase()));
    const procCalls = new Set((line.calls_proc || []).map(x => x.toUpperCase()));
    const extCalls = new Set((line.calls_ext || []).map(x => x.toUpperCase()));
    const extMap = (state.payload && state.payload.meta && state.payload.meta.extpgm_map) || {};
    const isSql = !!line.is_sql;

    let out = "";
    let last = 0;
    TOKEN_RE.lastIndex = 0;
    let m;
    while ((m = TOKEN_RE.exec(text)) !== null) {
      if (m.index > last) {
        out += escHtml(text.slice(last, m.index));
      }
      const rawTok = m[0];
      const up = rawTok.toUpperCase();

      if (m[1]) {
        const innerLit = rawTok.slice(1, -1).trim().toUpperCase();
        if (!OFFLINE_MODE && extCalls.has(innerLit)) {
          out += `<span class="code-drill" data-drill-pgm="${escHtml(innerLit)}" title="Klik untuk Drill-Down ke program ${escHtml(innerLit)}">${escHtml(rawTok)}</span>`;
        } else {
          out += `<span class="tok-str">${escHtml(rawTok)}</span>`;
        }
      } else if (m[2]) {
        out += `<span class="tok-bif">${escHtml(rawTok)}</span>`;
      } else if (m[3]) {
        if (srCalls.has(up) && state.srMap.has(up)) {
          out += `<span class="code-jump" data-jump-kind="SR" data-jump-target="${escHtml(up)}" title="Klik untuk lompat ke ${escHtml(up)}">${escHtml(rawTok)}</span>`;
        } else {
          out += `<span class="tok-ind">${escHtml(rawTok)}</span>`;
        }
      } else if (m[4]) {
        const afterSlash = rawTok.slice(1).toUpperCase();
        if (!OFFLINE_MODE && extCalls.has(afterSlash)) {
          const realPgm = (extMap[afterSlash] || afterSlash).toUpperCase();
          out += `/<span class="code-drill" data-drill-pgm="${escHtml(realPgm)}" title="Klik untuk Drill-Down CALL ke program ${escHtml(realPgm)}">${escHtml(rawTok.slice(1))}</span>`;
        } else {
          out += `<span class="tok-dir">${escHtml(rawTok)}</span>`;
        }
      } else if (m[5]) {
        out += `<span class="tok-clvar">${escHtml(rawTok)}</span>`;
      } else if (m[6]) {
        if (srCalls.has(up) && state.srMap.has(up)) {
          out += `<span class="code-jump" data-jump-kind="SR" data-jump-target="${escHtml(up)}" title="Lompat ke Subroutine ${escHtml(up)}">${escHtml(rawTok)}</span>`;
        } else if (procCalls.has(up) && state.procMap.has(up)) {
          out += `<span class="code-jump" data-jump-kind="PROC" data-jump-target="${escHtml(up)}" title="Lompat ke Procedure ${escHtml(up)}">${escHtml(rawTok)}</span>`;
        } else if (!OFFLINE_MODE && extCalls.has(up)) {
          const realPgm = (extMap[up] || up).toUpperCase();
          out += `<span class="code-drill" data-drill-pgm="${escHtml(realPgm)}" title="Klik untuk Drill-Down CALL ke program ${escHtml(realPgm)}">${escHtml(rawTok)}</span>`;
        } else if (isSql && KW_SQL.has(up)) {
          out += `<span class="tok-sql">${escHtml(rawTok)}</span>`;
        } else if (KW_CTRL.has(up)) {
          out += `<span class="tok-ctrl">${escHtml(rawTok)}</span>`;
        } else if (KW_LOOP.has(up)) {
          out += `<span class="tok-loop">${escHtml(rawTok)}</span>`;
        } else if (KW_ROUTINE.has(up)) {
          out += `<span class="tok-routine">${escHtml(rawTok)}</span>`;
        } else if (KW_IO.has(up)) {
          out += `<span class="tok-io">${escHtml(rawTok)}</span>`;
        } else if (KW_JUMP.has(up)) {
          out += `<span class="tok-jump">${escHtml(rawTok)}</span>`;
        } else {
          out += escHtml(rawTok);
        }
      } else {
        out += escHtml(rawTok);
      }
      last = TOKEN_RE.lastIndex;
    }
    if (last < text.length) {
      out += escHtml(text.slice(last));
    }
    return out;
  }

  function shortTagForSoftKind(kind) {
    const map = {
      UNUSED_VAR: "UNUSED VAR",
      UNUSED_CONST: "UNUSED CONST",
      UNUSED_DS: "UNUSED DS",
      UNUSED_FILE: "UNUSED FILE",
      UNUSED_PR: "UNUSED PR",
      UNUSED_KLIST: "UNUSED KLIST",
      UNUSED_PLIST: "UNUSED PLIST",
      ORPHANED_TAG: "ORPHAN TAG",
    };
    return map[kind] || "UNUSED";
  }

  function shortTagForWarnKind(kind) {
    const map = {
      WRITE_ONLY_VAR: "WRITE-ONLY",
      WRITE_ONLY_IND: "IND WRITE-ONLY",
      FIELD_ONLY_FILE: "FIELD-ONLY PF",
      UNVERIFIED_FILE: "CEK MANUAL",
    };
    return map[kind] || "WARN";
  }

  function rebuildLookups() {
    state.srMap.clear();
    state.procMap.clear();
    if (!state.payload) return;
    for (const sr of (state.payload.outline.subroutines || [])) {
      if (sr.alive) state.srMap.set(sr.name.toUpperCase(), sr);
    }
    for (const pr of (state.payload.outline.procedures || [])) {
      if (pr.alive) state.procMap.set(pr.name.toUpperCase(), pr);
    }
  }

  function renderOutline() {
    const body = $("outline-body");
    const p = state.payload;
    if (!p) {
      body.innerHTML = `<div style="color:var(--text-dim);font-size:12px;">Belum ada source yang dianalisis.</div>`;
      $("dialect-badge").textContent = "—";
      return;
    }
    $("dialect-badge").textContent = p.meta.dialect;

    const st = p.stats;
    let html = `
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-num">${st.total}</div><div class="stat-lbl">Total</div></div>
        <div class="stat-card"><div class="stat-num" style="color:var(--success)">${st.active}</div><div class="stat-lbl">Aktif</div></div>
        <div class="stat-card"><div class="stat-num" style="color:var(--danger)">${st.deleted}</div><div class="stat-lbl">Dihapus</div></div>
      </div>
      <div class="stat-grid-2">
        <div class="stat-card"><div class="stat-num" style="color:var(--warn)">${st.soft_unused_items || 0}</div><div class="stat-lbl">Unused Decl (Redup)</div></div>
        <div class="stat-card"><div class="stat-num" style="color:var(--accent)">${st.warnings || 0}</div><div class="stat-lbl">Warnings</div></div>
      </div>
    `;

    const bdEntries = Object.entries(st.breakdown || {});
    html += `<div class="nav-section"><div class="nav-sec-hdr"><span>Dihapus Otomatis</span><span>${st.deleted}</span></div>`;
    if (bdEntries.length) {
      html += `<ul class="nav-list">`;
      for (const [cat, cnt] of bdEntries) {
        html += `<li class="nav-item" data-audit-cat="${escHtml(cat)}" title="Klik untuk melihat di tab Audit">
          <span class="nav-name">${escHtml(cat)}</span>
          <span class="pill pill-mati">${cnt}</span>
        </li>`;
      }
      html += `</ul>`;
    } else {
      html += `<div style="color:var(--text-dim);font-size:11.5px;padding:4px 8px;">Tidak ada baris mati.</div>`;
    }
    html += `</div>`;

    const softItems = p.outline.soft_unused || [];
    const copySoftBtn = softItems.length ? `<button class="nav-mini-btn" data-copy-list="soft" title="Salin seluruh daftar Unused Decl ke clipboard">📋</button>` : "";
    html += `<div class="nav-section"><div class="nav-sec-hdr"><span>Unused Decl (Redup)</span><span class="sec-hdr-actions">${copySoftBtn}<span>${softItems.length}</span></span></div>`;
    if (softItems.length) {
      html += `<ul class="nav-list">`;
      for (const it of softItems) {
        html += `<li class="nav-item" data-soft-idx="${it.idx}" title="${escHtml(it.reason)} (SEQ ${escHtml(it.seq)})">
          <span class="nav-name">${escHtml(it.name)}</span>
          <span class="pill pill-warn">${escHtml(shortTagForSoftKind(it.kind))}</span>
        </li>`;
      }
      html += `</ul>`;
    } else {
      html += `<div style="color:var(--text-dim);font-size:11.5px;padding:4px 8px;">Semua deklarasi terpakai.</div>`;
    }
    html += `</div>`;

    const warnItems = p.outline.warnings || [];
    const copyWarnBtn = warnItems.length ? `<button class="nav-mini-btn" data-copy-list="warn" title="Salin seluruh daftar Warnings ke clipboard">📋</button>` : "";
    html += `<div class="nav-section"><div class="nav-sec-hdr"><span>Warnings (Cek)</span><span class="sec-hdr-actions">${copyWarnBtn}<span>${warnItems.length}</span></span></div>`;
    if (warnItems.length) {
      html += `<ul class="nav-list">`;
      for (const wt of warnItems) {
        html += `<li class="nav-item" data-warn-idx="${wt.idx}" data-warn-kind="${escHtml(wt.kind)}" data-warn-name="${escHtml(wt.name)}" title="${escHtml(wt.reason)} (SEQ ${escHtml(wt.seq)})">
          <span class="nav-name">${escHtml(wt.name)}</span>
          <span class="pill pill-sys">${escHtml(shortTagForWarnKind(wt.kind))}</span>
        </li>`;
      }
      html += `</ul>`;
    } else {
      html += `<div style="color:var(--text-dim);font-size:11.5px;padding:4px 8px;">Tidak ada warning.</div>`;
    }
    html += `</div>`;

    const srs = p.outline.subroutines || [];
    html += `<div class="nav-section"><div class="nav-sec-hdr"><span>Subroutines</span><span>${srs.length}</span></div>`;
    if (srs.length) {
      html += `<ul class="nav-list">`;
      for (const sr of srs) {
        const pillCls = !sr.alive ? "pill-mati" : (sr.status === "aktif" ? "pill-aktif" : "pill-sys");
        const callerCnt = (sr.callers || []).length;
        const focusBtn = (sr.alive && sr.block_id)
          ? `<button class="nav-mini-btn" data-focus-bid="${escHtml(sr.block_id)}" title="Mode Fokus: tampilkan hanya ${escHtml(sr.label)}">◎</button>`
          : "";
        html += `<li class="nav-item ${sr.alive ? "" : "dead"}" data-nav-idx="${sr.idx}" data-nav-alive="${sr.alive ? "1" : "0"}" data-nav-bid="${escHtml(sr.block_id || "")}" title="SEQ ${escHtml(sr.seq)} · Dipanggil ${callerCnt}x">
          <span class="nav-name">${escHtml(sr.label)}</span>
          ${focusBtn}
          <span class="pill ${pillCls}">${escHtml(sr.status)}</span>
        </li>`;
      }
      html += `</ul>`;
    } else {
      html += `<div style="color:var(--text-dim);font-size:11.5px;padding:4px 8px;">Tidak ada subroutine.</div>`;
    }
    html += `</div>`;

    const procs = p.outline.procedures || [];
    html += `<div class="nav-section"><div class="nav-sec-hdr"><span>Procedures</span><span>${procs.length}</span></div>`;
    if (procs.length) {
      html += `<ul class="nav-list">`;
      for (const pr of procs) {
        const pillCls = !pr.alive ? "pill-mati" : (pr.status === "aktif" ? "pill-aktif" : "pill-warn");
        const focusBtn = (pr.alive && pr.block_id)
          ? `<button class="nav-mini-btn" data-focus-bid="${escHtml(pr.block_id)}" title="Mode Fokus: tampilkan hanya ${escHtml(pr.name)}">◎</button>`
          : "";
        html += `<li class="nav-item ${pr.alive ? "" : "dead"}" data-nav-idx="${pr.idx}" data-nav-alive="${pr.alive ? "1" : "0"}" data-nav-bid="${escHtml(pr.block_id || "")}">
          <span class="nav-name">${escHtml(pr.name)}</span>
          ${focusBtn}
          <span class="pill ${pillCls}">${escHtml(pr.status)}</span>
        </li>`;
      }
      html += `</ul>`;
    } else {
      html += `<div style="color:var(--text-dim);font-size:11.5px;padding:4px 8px;">Tidak ada procedure.</div>`;
    }
    html += `</div>`;

    body.innerHTML = html;
  }

  function renderCodeCanvas() {
    const container = $("code-scroll");
    const wrap = $("canvas-wrap");
    const p = state.payload;
    state.rowMap.clear();
    state.lineSearchText.clear();
    state.highlightedIdxs = [];

    if (!p) return;

    const showSp = state.tab === "clean" && p.meta.has_fixed_rows;
    wrap.classList.toggle("hide-sp", !showSp);
    $("code-hdr-title").textContent = state.tab === "clean"
      ? `ALUR & KODE AKTIF (${p.stats.active} baris · Max Nesting ${p.meta.max_depth} · ${p.stats.soft_unused_items || 0} Unused · ${p.stats.warnings || 0} Warn)`
      : `SOURCE MENTAH BERTANDA / AUDIT (${p.stats.total} baris · ${p.stats.deleted} dihapus · ${p.stats.soft_unused_items || 0} unused decl)`;

    const chunks = [];
    if (state.tab === "clean") {
      let prevMajorClose = false;
      let count = 0;
      let lastSoftReason = "";
      for (const line of p.lines) {
        if (line.delete_reason) continue;
        const isMajorOpen = (line.draw_type === "OPEN" && (line.kind === "SR" || line.kind === "PROC") && line.depth === 0);
        const gapCls = (isMajorOpen && count > 0 && !prevMajorClose) ? " major-gap" : "";

        const lvl = line.depth || 0;
        let guides = "";
        for (let g = 0; g < lvl; g++) {
          guides += `<span class="ig ig-L${g % 6}" data-glvl="${g}">│  </span>`;
        }
        let sym = "";
        if (line.draw_type === "OPEN") {
          sym = `<span class="ig-sym ig-L${lvl % 6}">┌─ </span>`;
        } else if (line.draw_type === "MID") {
          sym = `<span class="ig-sym ig-L${lvl % 6}">├─ </span>`;
        } else if (line.draw_type === "CLOSE") {
          sym = `<span class="ig-sym ig-L${lvl % 6}">└─ </span>`;
        } else {
          const innerPad = lvl > 0 ? "   " : "";
          const contPad = line.is_cont ? "  " : "";
          sym = innerPad + contPad;
        }

        const safeBid = escHtml(line.block_id || "");
        const safeObid = escHtml(line.owner_block_id || "");
        let foldCell = `<span class="col-fold"></span>`;
        let foldBadge = "";
        if (line.draw_type === "OPEN" && line.block_id) {
          const isCol = state.collapsedBlocks.has(line.block_id);
          foldCell = `<span class="col-fold"><span class="fold-btn" data-fold-bid="${safeBid}" title="Lipat / Buka Blok">${isCol ? "▶" : "▼"}</span></span>`;
          if (isCol) {
            const blk = p.blocks[line.block_id];
            const spanCnt = blk ? Math.max(0, blk.close_idx - blk.open_idx) : 0;
            foldBadge = `<span class="fold-badge" data-fold-bid="${safeBid}">… [${spanCnt} baris terlipat]</span>`;
          }
        }

        let rowExtraCls = "";
        let badgeHtml = "";
        if (line.soft_unused_reason) {
          rowExtraCls += " soft-unused-row";
          if (line.soft_unused_reason !== lastSoftReason) {
            badgeHtml = `<span class="inline-badge badge-soft" title="${escHtml(line.soft_unused_reason)}">⚠ ${escHtml(shortTagForSoftKind(line.soft_unused_kind))}</span>`;
            lastSoftReason = line.soft_unused_reason;
          }
        } else {
          lastSoftReason = "";
          if (line.warning_reason) {
            rowExtraCls += " warn-only-row";
            badgeHtml = `<span class="inline-badge badge-warn" title="${escHtml(line.warning_reason)}">ℹ ${escHtml(shortTagForWarnKind(line.warning_kind))}</span>`;
          }
        }

        const codeHtml = line.role === "CTDATA" ? escHtml(line.raw) : highlightCode(line.body, line);
        state.lineSearchText.set(line.idx, `${line.seq || ""} ${line.role === "CTDATA" ? (line.raw || "") : (line.body || "")}`.toLowerCase());
        chunks.push(
          `<div class="code-row${gapCls}${rowExtraCls}" data-idx="${line.idx}" data-bid="${safeBid}" data-obid="${safeObid}" data-soft="${line.soft_unused_reason ? "1" : "0"}" data-decl="${line.is_decl ? "1" : "0"}">` +
          `<span class="col-seq">${escHtml(line.seq)}</span>` +
          `<span class="col-sp">${escHtml(line.sp || "")}</span>` +
          `${foldCell}` +
          `<span class="code-txt">${guides}${sym}${codeHtml}${foldBadge}</span>${badgeHtml}` +
          `</div>`
        );

        prevMajorClose = (line.draw_type === "CLOSE" && (line.kind === "SR" || line.kind === "PROC") && lvl === 0);
        count++;
      }
    } else {
      let lastTag = "";
      for (const line of p.lines) {
        state.lineSearchText.set(line.idx, `${line.seq || ""} ${line.raw || ""}`.toLowerCase());
        const safeBid = escHtml(line.block_id || "");
        const safeObid = escHtml(line.owner_block_id || "");
        if (line.delete_reason) {
          const tag = `DEL:${line.delete_reason}`;
          if (tag !== lastTag) {
            chunks.push(`<div class="del-banner" data-banner-cat="${escHtml(line.delete_reason.split(':')[0].trim())}">>>> [HAPUS | ${escHtml(line.delete_reason)}]</div>`);
            lastTag = tag;
          }
          chunks.push(
            `<div class="code-row del-row" data-idx="${line.idx}" data-bid="" data-obid="">` +
            `<span class="col-seq">${escHtml(line.seq)}</span>` +
            `<span class="col-fold"></span>` +
            `<span class="code-txt">${escHtml(line.raw)}</span>` +
            `</div>`
          );
        } else if (line.soft_unused_reason) {
          const tag = `SOFT:${line.soft_unused_reason}`;
          if (tag !== lastTag) {
            chunks.push(`<div class="del-banner soft-banner">>>> [UNUSED-DECL | ${escHtml(line.soft_unused_reason)}]</div>`);
            lastTag = tag;
          }
          chunks.push(
            `<div class="code-row soft-unused-row" data-idx="${line.idx}" data-bid="${safeBid}" data-obid="${safeObid}">` +
            `<span class="col-seq">${escHtml(line.seq)}</span>` +
            `<span class="col-fold"></span>` +
            `<span class="code-txt">${highlightCode(line.raw, line)}</span>` +
            `</div>`
          );
        } else {
          if (line.warning_reason) {
            const tag = `WARN:${line.warning_reason}`;
            if (tag !== lastTag) {
              chunks.push(`<div class="del-banner warn-banner">>>> [WARNING | ${escHtml(line.warning_reason)}]</div>`);
              lastTag = tag;
            }
          } else {
            lastTag = "";
          }
          chunks.push(
            `<div class="code-row" data-idx="${line.idx}" data-bid="${safeBid}" data-obid="${safeObid}">` +
            `<span class="col-seq">${escHtml(line.seq)}</span>` +
            `<span class="col-fold"></span>` +
            `<span class="code-txt">${highlightCode(line.raw, line)}</span>` +
            `</div>`
          );
        }
      }
    }

    container.innerHTML = chunks.join("");
    for (const el of container.querySelectorAll(".code-row")) {
      state.rowMap.set(Number(el.dataset.idx), el);
    }

    applyVisibilityFilters();
    applyAuditBannerVisibility();
    if (state.selectedBlockId) {
      highlightBlock(state.selectedBlockId, state.selectedLineIdx, false);
    }
    if (state.searchQuery) {
      runSearch(false);
    }
  }

  function _syncFoldRowDom(bid) {
    const p = state.payload;
    if (!p || !p.blocks || !p.blocks[bid]) return;
    const blk = p.blocks[bid];
    const rowEl = state.rowMap.get(blk.open_idx);
    if (!rowEl) return;
    const isCol = state.collapsedBlocks.has(bid);
    const foldBtn = rowEl.querySelector(".fold-btn[data-fold-bid]");
    if (foldBtn) foldBtn.textContent = isCol ? "▶" : "▼";
    const codeTxt = rowEl.querySelector(".code-txt");
    if (!codeTxt) return;
    const existingBadge = codeTxt.querySelector(".fold-badge");
    if (isCol) {
      const spanCnt = Math.max(0, blk.close_idx - blk.open_idx);
      if (existingBadge) {
        existingBadge.textContent = `… [${spanCnt} baris terlipat]`;
      } else {
        const sp = document.createElement("span");
        sp.className = "fold-badge";
        sp.dataset.foldBid = bid;
        sp.textContent = `… [${spanCnt} baris terlipat]`;
        codeTxt.appendChild(sp);
      }
    } else if (existingBadge) {
      existingBadge.remove();
    }
  }

  function applyVisibilityFilters() {
    if (state.tab !== "clean" || !state.payload) return;
    const p = state.payload;
    const rawRanges = [];
    for (const bid of state.collapsedBlocks) {
      const blk = p.blocks[bid];
      if (blk && blk.close_idx > blk.open_idx) {
        rawRanges.push([blk.open_idx + 1, blk.close_idx]);
      }
    }
    rawRanges.sort((a, b) => a[0] - b[0]);
    const hiddenRanges = [];
    for (const rg of rawRanges) {
      if (!hiddenRanges.length || rg[0] > hiddenRanges[hiddenRanges.length - 1][1] + 1) {
        hiddenRanges.push([rg[0], rg[1]]);
      } else if (rg[1] > hiddenRanges[hiddenRanges.length - 1][1]) {
        hiddenRanges[hiddenRanges.length - 1][1] = rg[1];
      }
    }
    const focusBlk = (state.focusBlockId && p.blocks[state.focusBlockId]) ? p.blocks[state.focusBlockId] : null;
    let rPtr = 0;
    for (const [idx, el] of state.rowMap.entries()) {
      while (rPtr < hiddenRanges.length && hiddenRanges[rPtr][1] < idx) rPtr++;
      const colHide = rPtr < hiddenRanges.length && idx >= hiddenRanges[rPtr][0] && idx <= hiddenRanges[rPtr][1];
      el.classList.toggle("collapsed-hidden", colHide);
      el.classList.toggle("soft-hidden", state.hideUnused && el.dataset.soft === "1");
      el.classList.toggle("decl-hidden", state.hideDecl && el.dataset.decl === "1");
      el.classList.toggle("focus-hidden", !!(focusBlk && (idx < focusBlk.open_idx || idx > focusBlk.close_idx)));
    }
  }

  const LAYOUT_DEFAULTS = {
    railWidth: 210,
    outlineWidth: 245,
    inspectorWidth: 285,
    codeFontSize: 13,
  };
  const LAYOUT_LIMITS = {
    railWidth: [150, 340],
    outlineWidth: [150, 520],
    inspectorWidth: [180, 560],
    codeFontSize: [9, 24],
  };
  const LAYOUT_STORAGE_KEY = "rpgflow_ui_layout_v4";

  function clampVal(v, minV, maxV) {
    return Math.max(minV, Math.min(maxV, v));
  }

  function saveLayoutPrefs() {
    try {
      localStorage.setItem(LAYOUT_STORAGE_KEY, JSON.stringify({
        railWidth: state.railWidth,
        outlineWidth: state.outlineWidth,
        inspectorWidth: state.inspectorWidth,
        codeFontSize: state.codeFontSize,
        railCollapsed: state.railCollapsed,
        showOutline: state.showOutline,
        showInspector: state.showInspector,
      }));
    } catch (_) {}
  }

  function applyLayoutDimensions() {
    const root = document.documentElement;
    root.style.setProperty("--rail-w", `${state.railWidth}px`);
    root.style.setProperty("--outline-w", `${state.outlineWidth}px`);
    root.style.setProperty("--inspector-w", `${state.inspectorWidth}px`);
    root.style.setProperty("--code-font-size", `${state.codeFontSize}px`);
    const btnDec = $("btn-font-dec");
    const btnInc = $("btn-font-inc");
    const btnRst = $("btn-font-reset");
    if (btnRst) btnRst.textContent = `${state.codeFontSize}px`;
    if (btnDec) btnDec.disabled = state.codeFontSize <= LAYOUT_LIMITS.codeFontSize[0];
    if (btnInc) btnInc.disabled = state.codeFontSize >= LAYOUT_LIMITS.codeFontSize[1];
  }

  function loadLayoutPrefs() {
    try {
      const raw = localStorage.getItem(LAYOUT_STORAGE_KEY);
      if (raw) {
        const d = JSON.parse(raw);
        if (typeof d.railWidth === "number") state.railWidth = clampVal(d.railWidth, ...LAYOUT_LIMITS.railWidth);
        if (typeof d.outlineWidth === "number") state.outlineWidth = clampVal(d.outlineWidth, ...LAYOUT_LIMITS.outlineWidth);
        if (typeof d.inspectorWidth === "number") state.inspectorWidth = clampVal(d.inspectorWidth, ...LAYOUT_LIMITS.inspectorWidth);
        if (typeof d.codeFontSize === "number") state.codeFontSize = clampVal(Math.round(d.codeFontSize), ...LAYOUT_LIMITS.codeFontSize);
        if (typeof d.railCollapsed === "boolean") state.railCollapsed = d.railCollapsed;
        if (typeof d.showOutline === "boolean") state.showOutline = d.showOutline;
        if (typeof d.showInspector === "boolean") state.showInspector = d.showInspector;
      }
    } catch (_) {}
    applyLayoutDimensions();
    applyWorkspacePanels();
  }

  function setCodeFontSize(nextSize) {
    state.codeFontSize = clampVal(Math.round(nextSize), ...LAYOUT_LIMITS.codeFontSize);
    applyLayoutDimensions();
    saveLayoutPrefs();
  }

  function resetAllLayout() {
    state.railWidth = LAYOUT_DEFAULTS.railWidth;
    state.outlineWidth = LAYOUT_DEFAULTS.outlineWidth;
    state.inspectorWidth = LAYOUT_DEFAULTS.inspectorWidth;
    state.codeFontSize = LAYOUT_DEFAULTS.codeFontSize;
    state.railCollapsed = false;
    state.showOutline = true;
    state.showInspector = true;
    applyLayoutDimensions();
    applyWorkspacePanels();
    saveLayoutPrefs();
    showToast("Tata letak panel & ukuran font kode dikembalikan ke default.");
  }

  function initResizableSplitters() {
    const splitters = document.querySelectorAll(".splitter[data-resize]");
    splitters.forEach((sp) => {
      const kind = sp.dataset.resize;

      sp.addEventListener("dblclick", () => {
        if (kind === "rail") state.railWidth = LAYOUT_DEFAULTS.railWidth;
        else if (kind === "outline") state.outlineWidth = LAYOUT_DEFAULTS.outlineWidth;
        else if (kind === "inspector") state.inspectorWidth = LAYOUT_DEFAULTS.inspectorWidth;
        applyLayoutDimensions();
        saveLayoutPrefs();
        showToast(`Lebar panel ${kind} dikembalikan ke standar.`);
      });

      sp.addEventListener("mousedown", (ev) => {
        if (ev.button !== 0) return;
        ev.preventDefault();
        const startX = ev.clientX;
        const startRail = state.railWidth;
        const startOutline = state.outlineWidth;
        const startInspector = state.inspectorWidth;
        const wsWidth = $("workspace").getBoundingClientRect().width;
        const minCanvas = 240;

        sp.classList.add("dragging");
        document.body.classList.add("is-resizing");

        function onMove(mv) {
          const dx = mv.clientX - startX;
          if (kind === "rail") {
            const otherW = (state.showOutline ? state.outlineWidth : 0) + (state.showInspector ? state.inspectorWidth : 0) + 18;
            const maxAllowed = Math.min(LAYOUT_LIMITS.railWidth[1], Math.max(LAYOUT_LIMITS.railWidth[0], wsWidth - otherW - minCanvas));
            state.railWidth = Math.round(clampVal(startRail + dx, LAYOUT_LIMITS.railWidth[0], maxAllowed));
          } else if (kind === "outline") {
            const railW = state.railCollapsed ? 52 : state.railWidth;
            const otherW = railW + (state.showInspector ? state.inspectorWidth : 0) + 18;
            const maxAllowed = Math.min(LAYOUT_LIMITS.outlineWidth[1], Math.max(LAYOUT_LIMITS.outlineWidth[0], wsWidth - otherW - minCanvas));
            state.outlineWidth = Math.round(clampVal(startOutline + dx, LAYOUT_LIMITS.outlineWidth[0], maxAllowed));
          } else if (kind === "inspector") {
            const railW = state.railCollapsed ? 52 : state.railWidth;
            const otherW = railW + (state.showOutline ? state.outlineWidth : 0) + 18;
            const maxAllowed = Math.min(LAYOUT_LIMITS.inspectorWidth[1], Math.max(LAYOUT_LIMITS.inspectorWidth[0], wsWidth - otherW - minCanvas));
            state.inspectorWidth = Math.round(clampVal(startInspector - dx, LAYOUT_LIMITS.inspectorWidth[0], maxAllowed));
          }
          applyLayoutDimensions();
        }

        function onUp() {
          sp.classList.remove("dragging");
          document.body.classList.remove("is-resizing");
          document.removeEventListener("mousemove", onMove);
          document.removeEventListener("mouseup", onUp);
          window.removeEventListener("blur", onUp);
          saveLayoutPrefs();
        }

        document.addEventListener("mousemove", onMove);
        document.addEventListener("mouseup", onUp);
        window.addEventListener("blur", onUp);
      });
    });
  }

  function applyWorkspacePanels() {
    const ws = $("workspace");
    ws.classList.toggle("rail-collapsed", state.railCollapsed);
    ws.classList.toggle("hide-outline", !state.showOutline);
    ws.classList.toggle("hide-inspector", !state.showInspector);
    $("btn-panel-outline").classList.toggle("active", state.showOutline);
    $("btn-panel-inspector").classList.toggle("active", state.showInspector);
  }

  function setFocusBlock(bid) {
    const p = state.payload;
    if (!p || !bid || !p.blocks[bid]) {
      state.focusBlockId = "";
      $("focus-banner").classList.remove("show");
      applyVisibilityFilters();
      return;
    }
    if (state.tab !== "clean") switchTab("clean");
    state.focusBlockId = bid;
    const blk = p.blocks[bid];
    $("focus-banner-text").textContent = `◎ Mode Fokus [${blk.kind}]: ${blk.label} (SEQ ${blk.open_seq} – ${blk.close_seq})`;
    $("focus-banner").classList.add("show");
    state.collapsedBlocks.delete(bid);
    applyVisibilityFilters();
    highlightBlock(bid, blk.open_idx, true);
  }

  function toggleBlockCollapse(bid) {
    if (!bid || !state.payload || !state.payload.blocks[bid]) return;
    if (state.collapsedBlocks.has(bid)) {
      state.collapsedBlocks.delete(bid);
    } else {
      state.collapsedBlocks.add(bid);
    }
    if (state.rowMap.size > 0) {
      _syncFoldRowDom(bid);
      applyVisibilityFilters();
    } else {
      renderCodeCanvas();
    }
    if (state.rightTab === "block" && state.selectedBlockId === bid) renderInspector(bid);
  }

  function ensureLineVisible(idx) {
    if (!state.payload || state.tab !== "clean") return;
    let changed = false;
    const unfoldedBids = [];
    const lineObj = state.payload.lines[idx];
    if (lineObj && lineObj.soft_unused_reason && state.hideUnused) {
      state.hideUnused = false;
      updateToggleButtons();
      changed = true;
    }
    if (lineObj && lineObj.is_decl && state.hideDecl) {
      state.hideDecl = false;
      updateToggleButtons();
      changed = true;
    }
    if (state.focusBlockId) {
      const fblk = state.payload.blocks[state.focusBlockId];
      if (fblk && (idx < fblk.open_idx || idx > fblk.close_idx)) {
        state.focusBlockId = "";
        $("focus-banner").classList.remove("show");
        changed = true;
      }
    }
    for (const bid of Array.from(state.collapsedBlocks)) {
      const blk = state.payload.blocks[bid];
      if (blk && idx > blk.open_idx && idx <= blk.close_idx) {
        state.collapsedBlocks.delete(bid);
        unfoldedBids.push(bid);
        changed = true;
      }
    }
    if (changed) {
      for (const ubid of unfoldedBids) _syncFoldRowDom(ubid);
      applyVisibilityFilters();
    }
  }

  function clearBlockHighlight() {
    for (const idx of state.highlightedIdxs) {
      const el = state.rowMap.get(idx);
      if (el) {
        el.classList.remove("hl-block", "hl-boundary", "hl-current");
        for (const g of el.querySelectorAll(".ig.rail-active")) {
          g.classList.remove("rail-active");
        }
      }
    }
    state.highlightedIdxs = [];
  }

  function highlightBlock(bid, focusLineIdx = -1, scroll = false) {
    clearBlockHighlight();
    state.selectedBlockId = bid || "";
    state.selectedLineIdx = focusLineIdx;

    const p = state.payload;
    if (!p) return;

    if (bid && p.blocks[bid]) {
      const blk = p.blocks[bid];
      const mids = new Set(blk.mid_indices || []);
      for (let i = blk.open_idx; i <= blk.close_idx; i++) {
        const el = state.rowMap.get(i);
        if (!el) continue;
        el.classList.add("hl-block");
        if (i === blk.open_idx || i === blk.close_idx || mids.has(i)) {
          el.classList.add("hl-boundary");
        }
        const rail = el.querySelector(`.ig[data-glvl="${blk.depth}"]`);
        if (rail) rail.classList.add("rail-active");
        state.highlightedIdxs.push(i);
      }
    }

    if (focusLineIdx >= 0) {
      const cel = state.rowMap.get(focusLineIdx);
      if (cel) {
        cel.classList.add("hl-current");
        if (!state.highlightedIdxs.includes(focusLineIdx)) {
          state.highlightedIdxs.push(focusLineIdx);
        }
        if (scroll) {
          cel.scrollIntoView({ behavior: "smooth", block: "center" });
        }
      }
    }

    renderBreadcrumb(bid);
    if (state.rightTab === "block") renderInspector(bid);
  }

  function renderBreadcrumb(bid) {
    const trail = $("breadcrumb-trail");
    const p = state.payload;
    const parts = [];
    if (state.progHistory.length) {
      state.progHistory.forEach((h, hi) => {
        const inRam = !!getClientCachedProg(h.libs, h.obj || h.program);
        const ramHint = inRam ? " · ⚡ Instan dari RAM Cache" : "";
        parts.push(`<span class="bc-prog" data-prog-back="${hi}" title="Kembali ke ${escHtml(h.program)} baris SEQ ${escHtml(h.seq || '0000.00')}${ramHint}">${inRam ? "⚡↩" : "↩"} ${escHtml(h.program)}</span>`);
      });
      if (p && p.meta) {
        parts.push(`<span class="bc-prog-cur">${escHtml(p.meta.program)}</span>`);
      }
    }
    if (p && bid && p.blocks[bid]) {
      const chain = [];
      let cur = bid;
      while (cur && p.blocks[cur]) {
        chain.push(p.blocks[cur]);
        cur = p.blocks[cur].parent_id;
      }
      chain.reverse();
      chain.forEach((blk) => {
        parts.push(`<span class="bc-item" data-bc-bid="${blk.id}" title="Fokus blok ${escHtml(blk.kind)}">${escHtml(blk.label)}</span>`);
      });
    } else if (!parts.length) {
      trail.innerHTML = `<span style="color:var(--text-dim);">Mainline / Root · Klik ganda variabel untuk Where-Used · Klik nama CALL untuk Drill-Down</span>`;
      return;
    }
    trail.innerHTML = parts.join(`<span class="bc-sep">›</span>`);
  }

  function collectSubtreeDetails(bid) {
    const p = state.payload;
    const callsSr = [];
    const callsProc = [];
    const sqlLines = [];
    const seenSr = new Set();
    const seenPr = new Set();
    const seenSql = new Set();

    function walk(id) {
      const b = p.blocks[id];
      if (!b) return;
      for (const c of (b.calls_sr || [])) {
        const k = `${c.name}@${c.idx}`;
        if (!seenSr.has(k)) { seenSr.add(k); callsSr.push(c); }
      }
      for (const c of (b.calls_proc || [])) {
        const k = `${c.name}@${c.idx}`;
        if (!seenPr.has(k)) { seenPr.add(k); callsProc.push(c); }
      }
      for (const s of (b.sql_lines || [])) {
        if (!seenSql.has(s.idx)) { seenSql.add(s.idx); sqlLines.push(s); }
      }
      for (const cid of (b.children_blocks || [])) walk(cid);
    }
    walk(bid);
    return { callsSr, callsProc, sqlLines };
  }

  function switchRightTab(rtab) {
    state.rightTab = rtab;
    $("rtab-block").classList.toggle("active", rtab === "block");
    $("rtab-wu").classList.toggle("active", rtab === "wu");
    if (!state.showInspector) {
      state.showInspector = true;
      applyWorkspacePanels();
    }
    if (rtab === "block") {
      renderInspector(state.selectedBlockId);
    } else {
      renderWhereUsed(state.wuVarName);
    }
  }

  function renderInspector(bid) {
    const body = $("inspector-body");
    const p = state.payload;
    if (!p || !bid || !p.blocks[bid]) {
      $("insp-id").textContent = "—";
      body.innerHTML = `<div style="color:var(--text-dim);font-size:12px;">Klik baris blok untuk inspeksi kondisi, cabang, <strong>Dipanggil Oleh (Callers)</strong>, EXSR/Proc, dan EXEC SQL.<br><br>Atau klik tab <strong>Where-Used</strong> / klik ganda nama variabel di kode.</div>`;
      return;
    }

    const blk = p.blocks[bid];
    $("insp-id").textContent = blk.id;
    const isCol = state.collapsedBlocks.has(bid);
    const activeLinesInBlock = p.lines.filter(l => !l.delete_reason && l.idx >= blk.open_idx && l.idx <= blk.close_idx).length;
    const focusBtnHtml = (blk.kind === "SR" || blk.kind === "PROC")
      ? `<button class="btn btn-sm" id="btn-insp-focus">${state.focusBlockId === bid ? "✕ Keluar Fokus" : "◎ Fokus Blok"}</button>`
      : "";

    let html = `
      <div class="insp-card">
        <span class="insp-kind">${escHtml(blk.kind)} · Depth ${blk.depth}</span>
        <div class="insp-title">${escHtml(blk.label)}</div>
        <div class="insp-range">SEQ ${escHtml(blk.open_seq)} – ${escHtml(blk.close_seq || blk.open_seq)} (${activeLinesInBlock} baris aktif)</div>
        <div class="insp-actions">
          <button class="btn btn-sm" id="btn-insp-fold">${isCol ? "▶ Buka" : "▼ Lipat"}</button>
          ${focusBtnHtml}
          <button class="btn btn-sm" id="btn-insp-copy">Salin</button>
        </div>
      </div>
    `;

    let callerBlk = blk;
    while (callerBlk && callerBlk.kind !== "SR" && callerBlk.kind !== "PROC" && callerBlk.parent_id) {
      callerBlk = p.blocks[callerBlk.parent_id];
    }
    if (callerBlk && (callerBlk.kind === "SR" || callerBlk.kind === "PROC")) {
      const callers = callerBlk.callers || [];
      html += `<div class="nav-section"><div class="nav-sec-hdr"><span>Dipanggil Oleh (${escHtml(callerBlk.name || callerBlk.label)})</span><span>${callers.length}</span></div>`;
      if (callers.length) {
        for (const cl of callers) {
          html += `<div class="tree-item" data-insp-idx="${cl.idx}" data-insp-bid="" data-push-hist="1" title="Klik untuk lompat ke pemanggil di SEQ ${escHtml(cl.seq)}">
            <span class="tree-tag" style="color:var(--success)">${escHtml(cl.op)}</span>
            <span class="nav-name">${escHtml(cl.caller)}</span>
            <span style="margin-left:auto;color:var(--text-dim);font-size:10.5px;">${escHtml(cl.seq)}</span>
          </div>`;
        }
      } else {
        html += `<div style="color:var(--text-dim);font-size:11.5px;padding:4px 6px;">Dipanggil otomatis oleh sistem / entry / copybook.</div>`;
      }
      html += `</div>`;
    }

    const nodes = [];
    for (const cid of (blk.children_blocks || [])) {
      const cb = p.blocks[cid];
      if (cb) nodes.push({ idx: cb.open_idx, kind: cb.kind, label: cb.label, bid: cb.id, isMid: false });
    }
    for (const md of (blk.mids || [])) {
      nodes.push({ idx: md.idx, kind: md.op, label: md.label, bid: blk.id, isMid: true });
    }
    nodes.sort((a, b) => a.idx - b.idx);

    html += `<div class="nav-section"><div class="nav-sec-hdr"><span>Isi &amp; Cabang Blok</span><span>${nodes.length}</span></div>`;
    if (nodes.length) {
      for (const nd of nodes) {
        html += `<div class="tree-item" data-insp-idx="${nd.idx}" data-insp-bid="${escHtml(nd.bid)}">
          <span class="tree-tag">[${escHtml(nd.kind)}]</span>
          <span class="nav-name">${escHtml(nd.label)}</span>
        </div>`;
      }
    } else {
      html += `<div style="color:var(--text-dim);font-size:11.5px;padding:4px 6px;">Tidak ada sub-blok bersarang.</div>`;
    }
    html += `</div>`;

    const { callsSr, callsProc, sqlLines } = collectSubtreeDetails(bid);
    html += `<div class="nav-section"><div class="nav-sec-hdr"><span>Panggilan &amp; SQL</span><span>${callsSr.length + callsProc.length + sqlLines.length}</span></div>`;
    if (callsSr.length || callsProc.length || sqlLines.length) {
      for (const c of callsSr) {
        html += `<div class="tree-item" data-insp-jump-kind="SR" data-insp-jump-target="${escHtml(c.name)}" data-from-idx="${c.idx}">
          <span class="tree-tag" style="color:var(--tok-routine)">EXSR</span>
          <span class="nav-name">${escHtml(c.name)}</span>
          <span style="margin-left:auto;color:var(--text-dim);font-size:10.5px;">${escHtml(c.seq)}</span>
        </div>`;
      }
      for (const c of callsProc) {
        html += `<div class="tree-item" data-insp-jump-kind="PROC" data-insp-jump-target="${escHtml(c.name)}" data-from-idx="${c.idx}">
          <span class="tree-tag" style="color:var(--tok-bif)">PROC</span>
          <span class="nav-name">${escHtml(c.name)}</span>
          <span style="margin-left:auto;color:var(--text-dim);font-size:10.5px;">${escHtml(c.seq)}</span>
        </div>`;
      }
      for (const s of sqlLines) {
        html += `<div class="tree-item" data-insp-idx="${s.idx}" data-insp-bid="${escHtml(bid)}">
          <span class="tree-tag" style="color:var(--tok-sql)">SQL</span>
          <span class="nav-name">${escHtml(s.label)}</span>
          <span style="margin-left:auto;color:var(--text-dim);font-size:10.5px;">${escHtml(s.seq)}</span>
        </div>`;
      }
    } else {
      html += `<div style="color:var(--text-dim);font-size:11.5px;padding:4px 6px;">Tidak ada EXSR, Proc call, atau EXEC SQL.</div>`;
    }
    html += `</div>`;

    body.innerHTML = html;

    const btnFold = $("btn-insp-fold");
    if (btnFold) btnFold.onclick = () => toggleBlockCollapse(bid);
    const btnFocus = $("btn-insp-focus");
    if (btnFocus) btnFocus.onclick = () => setFocusBlock(state.focusBlockId === bid ? "" : bid);
    const btnCopy = $("btn-insp-copy");
    if (btnCopy) {
      btnCopy.onclick = async () => {
        const txt = p.lines
          .filter(l => !l.delete_reason && l.idx >= blk.open_idx && l.idx <= blk.close_idx)
          .map(l => `${l.seq}|${l.raw}`)
          .join("\n");
        await copyTextSafe(txt, `Blok ${blk.label} disalin (${activeLinesInBlock} baris).`);
      };
    }
  }

  function renderWhereUsed(varName) {
    const body = $("inspector-body");
    const p = state.payload;
    const rawTarget = (varName || "").trim().toUpperCase();
    // Pertahankan QUALIFIED DS (DSIN.USID) jika ada di kode; jika berasal dari scope proc lokal, fallback ke nama pendek
    let target = rawTarget;
    if (p && target.includes(".")) {
      const hasExact = p.lines.some(l => !l.delete_reason && ((l.w && l.w.includes(target)) || (l.r && l.r.includes(target))));
      if (!hasExact) target = target.split(".").pop();
    }
    state.wuVarName = target;
    $("insp-id").textContent = target ? `WU:${target}` : "WU";

    let html = `
      <form id="wu-form" class="wu-search-row">
        <input id="inp-wu" type="text" value="${escHtml(target)}" placeholder="Nama variabel / *INxx…" autocomplete="off" />
        <button type="submit" class="btn btn-sm btn-primary">Cek</button>
      </form>
    `;

    if (!p) {
      html += `<div style="color:var(--text-dim);font-size:12px;">Analisis source terlebih dahulu.</div>`;
      body.innerHTML = html;
      return;
    }

    if (!target) {
      html += `<div style="color:var(--text-dim);font-size:12px;">Ketik nama variabel (atau <strong>klik ganda</strong> variabel mana pun di kode) untuk melihat semua baris <strong>WRITE (Ubah)</strong> dan <strong>READ (Baca)</strong>.</div>`;
      body.innerHTML = html;
      $("wu-form").onsubmit = (e) => { e.preventDefault(); renderWhereUsed($("inp-wu").value); };
      return;
    }

    const writes = [];
    const reads = [];
    for (const l of p.lines) {
      if (l.delete_reason) continue;
      const ws = l.w || [];
      const rs = l.r || [];
      if (ws.includes(target)) writes.push(l);
      if (rs.includes(target)) reads.push(l);
    }

    html += `
      <div class="stat-grid-2">
        <div class="stat-card"><div class="stat-num" style="color:var(--warn)">${writes.length}</div><div class="stat-lbl">WRITE (Ubah)</div></div>
        <div class="stat-card"><div class="stat-num" style="color:var(--success)">${reads.length}</div><div class="stat-lbl">READ (Baca)</div></div>
      </div>
    `;

    html += `<div class="nav-section"><div class="nav-sec-hdr"><span>Diubah / Diisi (WRITE)</span><span>${writes.length}</span></div>`;
    if (writes.length) {
      for (const l of writes) {
        html += `<div class="tree-item" data-insp-idx="${l.idx}" data-insp-bid="${escHtml(l.block_id || l.owner_block_id || "")}" data-push-hist="1" title="${escHtml(l.body)}">
          <span class="tree-tag tag-w">W</span>
          <span class="nav-name">${escHtml(l.routine)} · ${escHtml(l.body)}</span>
          <span style="margin-left:auto;color:var(--text-dim);font-size:10.5px;">${escHtml(l.seq)}</span>
        </div>`;
      }
    } else {
      html += `<div style="color:var(--text-dim);font-size:11.5px;padding:4px 6px;">Tidak ada operasi WRITE terdeteksi.</div>`;
    }
    html += `</div>`;

    html += `<div class="nav-section"><div class="nav-sec-hdr"><span>Dibaca / Dicek (READ)</span><span>${reads.length}</span></div>`;
    if (reads.length) {
      for (const l of reads) {
        html += `<div class="tree-item" data-insp-idx="${l.idx}" data-insp-bid="${escHtml(l.block_id || l.owner_block_id || "")}" data-push-hist="1" title="${escHtml(l.body)}">
          <span class="tree-tag tag-r">R</span>
          <span class="nav-name">${escHtml(l.routine)} · ${escHtml(l.body)}</span>
          <span style="margin-left:auto;color:var(--text-dim);font-size:10.5px;">${escHtml(l.seq)}</span>
        </div>`;
      }
    } else {
      html += `<div style="color:var(--text-dim);font-size:11.5px;padding:4px 6px;">Tidak ada operasi READ terdeteksi.</div>`;
    }
    html += `</div>`;

    body.innerHTML = html;
    $("wu-form").onsubmit = (e) => { e.preventDefault(); renderWhereUsed($("inp-wu").value); };
  }

  function renderImpactModal() {
    const p = state.payload;
    if (!p) return;
    const crud = (p.impact && p.impact.crud) || [];
    const calls = (p.impact && p.impact.calls) || [];
    const dtaaras = (p.impact && p.impact.dtaaras) || [];
    const srvpgms = (p.impact && p.impact.srvpgms) || [];
    const objCnt = dtaaras.length + srvpgms.length;

    $("itab-crud").textContent = `Database / File CRUD (${crud.length})`;
    $("itab-calls").textContent = `External Program CALL (${calls.length})`;
    $("itab-objs").textContent = `DTAARA & SRVPGM (${objCnt})`;
    $("itab-crud").classList.toggle("active", state.impactTab === "crud");
    $("itab-calls").classList.toggle("active", state.impactTab === "calls");
    $("itab-objs").classList.toggle("active", state.impactTab === "objs");

    const body = $("impact-body");
    if (state.impactTab === "crud") {
      if (!crud.length) {
        body.innerHTML = `<div style="color:var(--text-dim);padding:12px;">Tidak ada operasi RPG I/O maupun EXEC SQL terdeteksi.</div>`;
        return;
      }
      let html = `<table class="crud-table"><thead><tr><th>File / Tabel</th><th>Sumber</th><th>Operasi CRUD</th><th>Lokasi (Klik SEQ)</th></tr></thead><tbody>`;
      for (const row of crud) {
        const fmtNote = row.formats && row.formats.length ? `<div style="font-size:10.5px;color:var(--text-dim);">Fmt: ${escHtml(row.formats.join(", "))}</div>` : "";
        const opsHtml = (row.ops || []).map(op => `<span class="crud-pill cp-${escHtml(String(op || "").replace(/[^A-Za-z0-9_-]/g, ""))}">${escHtml(op)}</span>`).join("");
        const refsHtml = (row.refs || []).slice(0, 12).map(rf =>
          `<span class="ref-chip" data-impact-idx="${rf.idx}" title="${escHtml(rf.op)} di ${escHtml(rf.routine)}">${escHtml(rf.seq)} (${escHtml(rf.op)})</span>`
        ).join("") + (row.count > 12 ? `<span style="font-size:10.5px;color:var(--text-dim);"> +${row.count - 12} lagi</span>` : "");
        html += `<tr>
          <td><strong style="font-family:var(--font-code)">${escHtml(row.name)}</strong>${fmtNote}</td>
          <td>${escHtml((row.sources || []).join(" + "))}</td>
          <td>${opsHtml}</td>
          <td>${refsHtml}</td>
        </tr>`;
      }
      html += `</tbody></table>`;
      body.innerHTML = html;
    } else if (state.impactTab === "calls") {
      if (!calls.length) {
        body.innerHTML = `<div style="color:var(--text-dim);padding:12px;">Tidak ada panggilan CALL / CALLB / CALLP EXTPGM terdeteksi.</div>`;
        return;
      }
      let html = `<table class="crud-table"><thead><tr><th>Program Eksternal</th><th>Jumlah</th><th>Lokasi Panggilan (Klik SEQ)</th></tr></thead><tbody>`;
      for (const c of calls) {
        const isVar = !!(c.is_var || c.program === "*VARIABLE");
        const varBadge = isVar
          ? ` <span class="pill pill-warn" title="Panggilan program dinamis melalui variabel">via var: ${escHtml(c.var_name || "*VAR")}</span>` +
            ((c.var_hints && c.var_hints.length) ? `<div style="font-size:10.5px;color:var(--accent);margin-top:2px;">Diisi: ${escHtml(c.var_hints.join(" · "))}</div>` : `<div style="font-size:10.5px;color:var(--text-dim);margin-top:2px;">Lacak nilai variabel di Relasi Objek → tab ⚡ Trace *VARIABLE</div>`)
          : "";
        const libNote = (!isVar && c.lib) ? `<div style="font-size:10.5px;color:var(--text-dim);">Lib: ${escHtml(c.lib)}</div>` : "";
        const refsHtml = (c.refs || []).slice(0, 15).map(rf =>
          rf.idx >= 0
            ? `<span class="ref-chip" data-impact-idx="${rf.idx}" title="${escHtml(rf.op)} di ${escHtml(rf.routine)}">${escHtml(rf.seq)} · ${escHtml(rf.routine)}</span>`
            : `<span class="ref-chip" style="cursor:default;opacity:0.8;" title="Terdeteksi dari DSPPGMREF">${escHtml(rf.seq)} · ${escHtml(rf.routine)}</span>`
        ).join("");
        const drillBtn = (!OFFLINE_MODE && !isVar)
          ? ` <button type="button" class="nav-mini-btn" data-impact-drill="${escHtml(c.lib && c.lib !== "*LIBL" ? c.lib + "/" + c.program : c.program)}" data-impact-from="${(c.refs && c.refs[0] && c.refs[0].idx >= 0) ? c.refs[0].idx : -1}" title="Drill-Down: buka source ${escHtml(c.program)}">📖 Drill</button>`
          : "";
        html += `<tr>
          <td><strong style="font-family:var(--font-code);color:${isVar ? "var(--warn)" : "var(--tok-routine)"}">${escHtml(c.program)}</strong>${drillBtn}${varBadge}${libNote}</td>
          <td>${c.count}x</td>
          <td>${refsHtml}</td>
        </tr>`;
      }
      html += `</tbody></table>`;
      body.innerHTML = html;
    } else {
      if (!objCnt) {
        body.innerHTML = `<div style="color:var(--text-dim);padding:12px;">Tidak ada referensi *DTAARA atau *SRVPGM non-sistem terdeteksi.</div>`;
        return;
      }
      let html = `<table class="crud-table"><thead><tr><th>Tipe</th><th>Nama Objek</th><th>Library</th><th>Sumber Deteksi</th></tr></thead><tbody>`;
      for (const d of dtaaras) {
        html += `<tr>
          <td><span class="crud-pill cp-UPDATE">*DTAARA</span></td>
          <td><strong style="font-family:var(--font-code)">${escHtml(d.name)}</strong></td>
          <td style="font-family:var(--font-code)">${escHtml(d.lib || "*LIBL")}</td>
          <td>${escHtml(d.source || "DSPPGMREF")}</td>
        </tr>`;
      }
      for (const sp of srvpgms) {
        html += `<tr>
          <td><span class="crud-pill cp-READ">*SRVPGM</span></td>
          <td><strong style="font-family:var(--font-code)">${escHtml(sp.name)}</strong></td>
          <td style="font-family:var(--font-code)">${escHtml(sp.lib || "*LIBL")}</td>
          <td>${escHtml(sp.source || "DSPPGMREF")}</td>
        </tr>`;
      }
      html += `</tbody></table>`;
      body.innerHTML = html;
    }
  }

  /* FLOW DIAGRAM MODAL (MERMAID.JS & DRAW.IO) */
  const diagState = { mode: "process", blockId: "", lastMermaid: "" };

  function buildOfflineMermaidJS(payload, mode, blockId) {
    const cleanLbl = (s) => String(s || "").replace(/\s+/g, " ").replace(/["[\]{}]/g, "'").slice(0, 50);
    const meta = payload.meta || {};
    const outline = payload.outline || {};
    const impact = payload.impact || {};
    const blocks = payload.blocks || {};
    if (mode === "process") {
      const pf = payload.process_flow || {};
      const routines = pf.routines || {};
      const lines = [`%% Alur Proses — ${meta.program || ""}`, "flowchart TD", `    P_START(["START: ${cleanLbl(meta.program)}"])`];
      let prev = "P_START";
      const mainKey = pf.main_key || "MAINLINE";
      const mainRt = routines[mainKey];
      if (pf.has_inzsr && pf.inzsr_key) {
        lines.push(`    P_INZ["Init: ${cleanLbl(pf.inzsr_key)}"]`, `    ${prev} --> P_INZ`);
        prev = "P_INZ";
      }
      if (mainRt && (mainRt.nodes || []).length) {
        let stepNo = 0;
        for (const nd of (mainRt.nodes || []).slice(0, 60)) {
          stepNo++;
          const nid = `PS_${stepNo}`;
          const lbl = nd.label || nd.target_key || nd.type || "STEP";
          lines.push(`    ${nid}["${cleanLbl(lbl)}"]`, `    ${prev} --> ${nid}`);
          prev = nid;
        }
      } else {
        (outline.subroutines || []).filter(s => s.alive).slice(0, 40).forEach((s, i) => {
          const nid = `PS_${i + 1}`;
          lines.push(`    ${nid}["SR: ${cleanLbl(s.label)}"]`, `    ${prev} --> ${nid}`);
          prev = nid;
        });
      }
      lines.push('    P_STOP(["STOP"])', `    ${prev} --> P_STOP`);
      return lines.join("\n") + "\n";
    }
    if (mode === "callgraph") {
      const lines = [`%% Call Graph — ${meta.program || ""}`, "flowchart LR", `    N_MAIN(["MAINLINE (${cleanLbl(meta.program)})"])`];
      const srIds = {};
      (outline.subroutines || []).filter(s => s.alive).forEach((s, i) => {
        srIds[s.name.toUpperCase()] = `SR_${i + 1}`;
        lines.push(`    SR_${i + 1}["SR: ${cleanLbl(s.label)}"]`);
      });
      (outline.subroutines || []).filter(s => s.alive).forEach((s) => {
        const dst = srIds[s.name.toUpperCase()];
        const seen = new Set();
        (s.callers || []).forEach(c => {
          const cn = (c.caller || "MAINLINE").toUpperCase();
          const src = cn === "MAINLINE" ? "N_MAIN" : (srIds[cn.split(".").pop()] || "N_MAIN");
          const k = `${src}->${dst}`;
          if (!seen.has(k)) { seen.add(k); lines.push(`    ${src} --> ${dst}`); }
        });
      });
      (impact.calls || []).forEach((cl, i) => {
        lines.push(`    EXT_${i + 1}[["CALL ${cleanLbl(cl.program)}"]]`);
        lines.push(`    N_MAIN --> EXT_${i + 1}`);
      });
      return lines.join("\n") + "\n";
    }
    const blk = blockId ? blocks[blockId] : null;
    const lines = [`%% Flowchart — ${blk ? blk.label : "MAINLINE"}`, "flowchart TD", `    F_START(["MULAI: ${cleanLbl(blk ? blk.label : "MAINLINE")}"])`];
    let prev = "F_START";
    const children = blk ? (blk.children_blocks || []) : (outline.root_blocks || []).filter(id => !["SR", "PROC", "DS", "PI", "PR"].includes((blocks[id] || {}).kind));
    children.slice(0, 60).forEach((cid, i) => {
      const b = blocks[cid];
      if (!b) return;
      const nid = `B_${i + 1}`;
      lines.push(`    ${nid}["[${b.kind}] ${cleanLbl(b.label)}"]`);
      lines.push(`    ${prev} --> ${nid}`);
      prev = nid;
    });
    lines.push('    F_END(["SELESAI"])', `    ${prev} --> F_END`);
    return lines.join("\n") + "\n";
  }

  function populateDiagramTargets() {
    const sel = $("sel-diag-target");
    const p = state.payload;
    if (!p) return;
    const opts = [`<option value="">MAINLINE (Root)</option>`];
    for (const sr of (p.outline.subroutines || [])) {
      if (sr.alive && sr.block_id) {
        opts.push(`<option value="${escHtml(sr.block_id)}">SR: ${escHtml(sr.label)} (SEQ ${escHtml(sr.seq)})</option>`);
      }
    }
    for (const pr of (p.outline.procedures || [])) {
      if (pr.alive && pr.block_id) {
        opts.push(`<option value="${escHtml(pr.block_id)}">PROC: ${escHtml(pr.name)} (SEQ ${escHtml(pr.seq)})</option>`);
      }
    }
    sel.innerHTML = opts.join("");
    if (state.focusBlockId && p.blocks[state.focusBlockId]) {
      sel.value = state.focusBlockId;
      diagState.blockId = state.focusBlockId;
    } else {
      diagState.blockId = sel.value || "";
    }
  }

  function _buildDiagramQueryParams() {
    const expParam = Array.from(pfState.expandedKeys).join(",");
    const compParam = pfState.compact ? "1" : "0";
    return `?mode=${encodeURIComponent(diagState.mode)}&block_id=${encodeURIComponent(diagState.blockId)}&compact=${compParam}&expanded=${encodeURIComponent(expParam)}`;
  }

  async function refreshDiagramPreview() {
    if (!state.payload) return;
    const isProc = diagState.mode === "process";
    $("dtab-process").classList.toggle("active", isProc);
    $("dtab-callgraph").classList.toggle("active", diagState.mode === "callgraph");
    $("dtab-flowchart").classList.toggle("active", diagState.mode === "flowchart");
    $("sel-diag-target").style.display = diagState.mode === "flowchart" ? "" : "none";
    $("pf-subbar").style.display = isProc ? "flex" : "none";
    $("pf-body").style.display = isProc ? "block" : "none";
    $("diag-text-wrap").style.display = isProc ? "none" : "flex";

    if (isProc) {
      renderProcessFlowModal();
      return;
    }

    const preview = $("diag-preview");
    if (OFFLINE_MODE) {
      const mmd = buildOfflineMermaidJS(state.payload, diagState.mode, diagState.blockId);
      diagState.lastMermaid = mmd;
      preview.value = mmd;
      return;
    }
    const seq = ++state.reqSeq.diagram;
    preview.value = "Menghasilkan diagram Mermaid.js...";
    try {
      const r = await apiFetch(`/api/export/mermaid${_buildDiagramQueryParams()}&preview=1`, { abortKey: "diagram" });
      if (r.aborted || seq !== state.reqSeq.diagram) return;
      if (r.ok && r.data && r.data.ok) {
        diagState.lastMermaid = r.data.mermaid || "";
        preview.value = diagState.lastMermaid;
      } else {
        preview.value = (r.data && r.data.error) || "Gagal membuat diagram.";
      }
    } catch (_) {
      if (seq === state.reqSeq.diagram) preview.value = "Gagal menghubungi server lokal.";
    }
  }

  async function copyActiveDiagramMermaid() {
    if (!state.payload) return;
    if (OFFLINE_MODE) {
      const mmd = buildOfflineMermaidJS(state.payload, diagState.mode, diagState.blockId);
      copyTextSafe(mmd, "Kode Mermaid disalin ke clipboard.");
      return;
    }
    try {
      const r = await apiFetch(`/api/export/mermaid${_buildDiagramQueryParams()}&preview=1`);
      if (r.ok && r.data && r.data.ok && r.data.mermaid) {
        diagState.lastMermaid = r.data.mermaid;
        copyTextSafe(r.data.mermaid, "Kode Mermaid disalin ke clipboard.");
      } else {
        showToast((r.data && r.data.error) || "Gagal membuat kode Mermaid.");
      }
    } catch (_) {
      showToast("Gagal menghubungi server lokal.");
    }
  }

  function buildClientFilename(progLabel, infoTag, ext) {
    const cleanSeg = (v, toUpper = true) => {
      let s = String(v || "").trim();
      if (toUpper) s = s.toUpperCase();
      return s.replace(/[^A-Za-z0-9_#-]+/g, "_").replace(/^[_.]|[_.]$/g, "");
    };
    const raw = String(progLabel || "").trim();
    let libS = "", pgmS = "";
    if (raw.includes("/")) {
      const idxS = raw.indexOf("/");
      const lb = raw.slice(0, idxS).trim();
      const pg = raw.slice(idxS + 1).trim();
      libS = lb.startsWith("*") ? "" : cleanSeg(lb, true);
      pgmS = cleanSeg(pg, true);
    } else {
      pgmS = cleanSeg(raw, true);
    }
    const parts = [];
    if (libS) parts.push(libS);
    parts.push(pgmS || "RPGSRC");
    const infoS = cleanSeg(infoTag, false);
    if (infoS) parts.push(infoS);
    const extS = String(ext || "txt").replace(/^\.+/, "").toLowerCase();
    return parts.join(".") + (extS ? "." + extS : "");
  }

  async function downloadDiagramFile(fmt) {
    if (!state.payload) return;
    const progLbl = (state.payload.meta && state.payload.meta.program) || "RPGSRC";
    if (OFFLINE_MODE) {
      showToast("Unduh file .DRAWIO / .TXT proses tersedia di mode server online.");
      return;
    }
    if (state.activeSyncPromise) {
      try { await state.activeSyncPromise; } catch (_) {}
    }
    try {
      const r = await apiFetch(`/api/export/${fmt}${_buildDiagramQueryParams()}`);
      if (!r.ok) {
        showToast((r.data && r.data.error) || "Gagal mengunduh diagram.");
        return;
      }
      const blob = await r.res.blob();
      const disp = r.res.headers.get("content-disposition") || "";
      const m = disp.match(/filename="([^"]+)"/);
      const isProcTxt = (fmt === "process.txt");
      const fname = m ? m[1] : buildClientFilename(progLbl, isProcTxt ? "alur_proses" : diagState.mode, isProcTxt ? "txt" : "drawio");
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(`Berhasil mengunduh ${fname}`);
    } catch (err) {
      showToast(`Gagal mengunduh: ${err}`);
    }
  }

  /* QUICK HISTORY OBJEK (10 OBJEK TERAKHIR DI BROWSER) */
  const HIST_STORAGE_KEY = "rpgflow_obj_history_v5";

  function loadObjHistory() {
    try {
      const arr = JSON.parse(localStorage.getItem(HIST_STORAGE_KEY) || "[]");
      return Array.isArray(arr) ? arr : [];
    } catch (_) {
      return [];
    }
  }

  function pushObjHistory(objStr, libsStr, programLabel) {
    const cleanObj = (objStr || "").trim().toUpperCase();
    const cleanLibs = (libsStr || "").trim().toUpperCase();
    if (!cleanObj) return;
    let arr = loadObjHistory().filter(it => it.object !== cleanObj);
    arr.unshift({ object: cleanObj, libraries: cleanLibs, program: programLabel || cleanObj });
    arr = arr.slice(0, 10);
    try {
      localStorage.setItem(HIST_STORAGE_KEY, JSON.stringify(arr));
    } catch (_) {}
  }

  function normalizeLibsKey(libsVal) {
    return String(libsVal || "")
      .split(",")
      .map(s => s.trim().toUpperCase())
      .filter(Boolean)
      .filter((v, i, a) => a.indexOf(v) === i)
      .join(", ");
  }

  function normalizeObjKey(objVal) {
    return String(objVal || "").replace(/^\*LIBL\//i, "").trim().toUpperCase();
  }

  function makeClientCacheKey(libsVal, objVal) {
    return `${normalizeLibsKey(libsVal)}||${normalizeObjKey(objVal)}`;
  }

  function getClientCachedProg(libsVal, objVal) {
    const libsNorm = normalizeLibsKey(libsVal);
    const objNorm = normalizeObjKey(objVal);
    if (!objNorm) return null;
    const directKey = `${libsNorm}||${objNorm}`;
    if (state.progMemCache.has(directKey)) {
      const hit = state.progMemCache.get(directKey);
      state.progMemCache.delete(directKey);
      state.progMemCache.set(directKey, hit);
      return { key: directKey, entry: hit };
    }
    const isExplicit = objNorm.includes("/");
    const shortName = isExplicit ? objNorm.split("/").pop() : objNorm;
    const entries = Array.from(state.progMemCache.entries()).reverse();
    for (const [k, ent] of entries) {
      if (ent.libsNorm !== libsNorm) continue;
      if (isExplicit && ent.program === objNorm) {
        state.progMemCache.delete(k);
        state.progMemCache.set(k, ent);
        return { key: k, entry: ent };
      }
      if (!isExplicit && ent.shortName === shortName) {
        state.progMemCache.delete(k);
        state.progMemCache.set(k, ent);
        return { key: k, entry: ent };
      }
    }
    return null;
  }

  function saveCurrentProgViewState() {
    if (!state.activeCacheKey || !state.progMemCache.has(state.activeCacheKey)) return;
    const cur = state.progMemCache.get(state.activeCacheKey);
    cur.lastLineIdx = state.selectedLineIdx;
    cur.lastTab = state.tab;
    cur.lastSeq = (state.selectedLineIdx >= 0 && state.payload && state.payload.lines[state.selectedLineIdx])
      ? state.payload.lines[state.selectedLineIdx].seq : (cur.lastSeq || "");
  }

  function putClientCachedProg(libsVal, objVal, payload) {
    const libsNorm = normalizeLibsKey(libsVal);
    const objNorm = normalizeObjKey(objVal);
    const progLbl = ((payload && payload.meta && payload.meta.program) || objNorm).toUpperCase();
    const shortName = progLbl.includes("/") ? progLbl.split("/").pop() : progLbl;
    const key = `${libsNorm}||${objNorm}`;
    // Hapus duplikat program yang sama di scope sama (mis. MYPGM vs LIB/MYPGM) agar daftar RAM tidak dobel
    for (const [k, ent] of Array.from(state.progMemCache.entries())) {
      if (ent.libsNorm === libsNorm && ent.program === progLbl && k !== key) {
        state.progMemCache.delete(k);
      }
    }
    const lineCount = (payload && payload.lines) ? payload.lines.length : 0;
    state.progMemCache.delete(key);
    state.progMemCache.set(key, {
      libs: libsNorm,
      libsNorm,
      obj: objNorm,
      program: progLbl,
      shortName,
      payload,
      lineCount,
      lastLineIdx: -1,
      lastSeq: "",
      lastTab: "clean",
      cachedAt: Date.now(),
    });
    const MAX_CACHE_TOTAL_LINES = 60000;
    const totalCachedLines = () => {
      let tot = 0;
      for (const e of state.progMemCache.values()) tot += (e.lineCount || 0);
      return tot;
    };
    while (state.progMemCache.size > 1 && (state.progMemCache.size > state.progCacheMax || totalCachedLines() > MAX_CACHE_TOTAL_LINES)) {
      const oldestKey = state.progMemCache.keys().next().value;
      state.progMemCache.delete(oldestKey);
    }
    state.activeCacheKey = key;
    updateRamCacheBadge();
  }

  function evictClientCachedProg(libsVal, objVal) {
    const libsNorm = normalizeLibsKey(libsVal);
    const objNorm = normalizeObjKey(objVal);
    const shortName = objNorm.includes("/") ? objNorm.split("/").pop() : objNorm;
    for (const [k, ent] of Array.from(state.progMemCache.entries())) {
      if (ent.libsNorm === libsNorm && (ent.obj === objNorm || ent.program === objNorm || ent.shortName === shortName)) {
        state.progMemCache.delete(k);
      }
    }
    updateRamCacheBadge();
  }

  function updateRamCacheBadge() {
    const btnH = $("btn-history");
    const cnt = state.progMemCache.size;
    if (btnH) {
      btnH.textContent = cnt > 0 ? `🕒 ${cnt}` : "🕒";
      btnH.title = cnt > 0
        ? `Riwayat & ⚡ ${cnt}/${state.progCacheMax} source tersimpan di RAM (pindah instan tanpa analisis ulang)`
        : "Riwayat 10 objek terakhir & RAM Cache";
    }
    const btnRef = $("btn-analyze-refresh");
    if (btnRef) {
      btnRef.disabled = !(state.connected && (($("inp-obj") && $("inp-obj").value.trim()) || state.payload));
    }
  }

  function renderObjHistoryMenu() {
    const menu = $("history-menu");
    const arr = loadObjHistory();
    const ramItems = Array.from(state.progMemCache.values()).reverse();
    let html = "";
    if (ramItems.length) {
      html += `<div class="hist-hdr"><span style="color:var(--accent);">⚡ Tersimpan di RAM (${ramItems.length}/${state.progCacheMax} · Instan)</span><button type="button" class="nav-mini-btn" data-ram-clear="1" title="Bersihkan seluruh RAM cache sesi ini">Kosongkan</button></div>`;
      for (const r of ramItems) {
        const isCur = (state.payload && state.payload.meta && state.payload.meta.program === r.program);
        const seqTag = r.lastSeq ? ` · SEQ ${escHtml(r.lastSeq)}` : "";
        html += `<div class="hist-item" data-ram-obj="${escHtml(r.obj)}" data-ram-libs="${escHtml(r.libs)}" style="${isCur ? "background:rgba(56,189,248,0.12);" : ""}">
          <span class="hist-obj" style="color:var(--accent);">${isCur ? "● " : "⚡ "}${escHtml(r.program)}</span>
          <span class="hist-lib">${escHtml(r.libs || "(*LIBL)")}${seqTag}</span>
        </div>`;
      }
      html += `<div style="border-top:1px solid var(--border);margin:4px 0;"></div>`;
    }
    html += `<div class="hist-hdr"><span>Riwayat Objek (${arr.length})</span>${arr.length ? `<button type="button" class="nav-mini-btn" data-hist-clear="1" title="Hapus riwayat">Bersihkan</button>` : ""}</div>`;
    if (!arr.length) {
      html += `<div style="color:var(--text-dim);font-size:11.5px;padding:6px;">Belum ada riwayat objek yang dibuka.</div>`;
    } else {
      for (const it of arr) {
        const cached = !!getClientCachedProg(it.libraries || "", it.object);
        html += `<div class="hist-item" data-hist-obj="${escHtml(it.object)}" data-hist-libs="${escHtml(it.libraries || "")}">
          <span class="hist-obj">${cached ? "⚡ " : ""}${escHtml(it.object)}</span>
          <span class="hist-lib">${escHtml(it.libraries || it.program || "(*LIBL)")}</span>
        </div>`;
      }
    }
    menu.innerHTML = html;
  }

  /* ==============================================================
     MODAL ALUR PROSES EKSEKUSI (START -> STOP · MAINLINE SPINE)
     ============================================================== */
  const pfState = {
    compact: false,          // false = Flow Besar (Spine + IO/SQL), true = Super Ringkas (Routine & CALL)
    expandedKeys: new Set(), // routine keys currently expanded inline
    level: 0,                // kedalaman aktif (0 = Mainline, 1..maxDepth = per level)
    maxDepth: 0,             // kedalaman maksimum otomatis dari pohon panggilan program
    includeUtil: false,      // apakah subroutine utilitas (>=4x) ikut dibuka otomatis
  };

  function _collectPfChildRoutineKeys(nodes, includeUtil) {
    const out = [];
    const seen = new Set();
    function walk(nlist) {
      for (const nd of (nlist || [])) {
        if ((nd.type === "EXSR" || nd.type === "PROC") && nd.target_key) {
          if ((includeUtil || !nd.is_util) && !seen.has(nd.target_key)) {
            seen.add(nd.target_key);
            out.push(nd.target_key);
          }
        } else if (nd.branches) {
          for (const br of nd.branches) walk(br.children);
        }
      }
    }
    walk(nodes);
    return out;
  }

  function computePfMaxDepth(pf, includeUtil) {
    if (!pf || !pf.routines) return 0;
    const routines = pf.routines;
    let best = 0;

    function dfs(rKey, curDepth, pathSet) {
      if (curDepth > best) best = curDepth;
      if (curDepth >= 16) return;
      const rObj = routines[rKey];
      if (!rObj) return;
      const effNodes = filterPfNodes(rObj.nodes || [], pfState.compact);
      const children = _collectPfChildRoutineKeys(effNodes, includeUtil);
      for (const ck of children) {
        if (!routines[ck] || pathSet.has(ck)) continue;
        const nxtPath = new Set(pathSet);
        nxtPath.add(ck);
        dfs(ck, curDepth + 1, nxtPath);
      }
    }

    if (pf.has_inzsr && pf.inzsr_key && routines[pf.inzsr_key]) {
      dfs(pf.inzsr_key, 1, new Set([pf.inzsr_key]));
    }
    const mainKey = pf.main_key || "MAINLINE";
    if (routines[mainKey]) {
      dfs(mainKey, 0, new Set([mainKey]));
    }
    return best;
  }

  function syncPfLevelControls(pf) {
    const maxD = computePfMaxDepth(pf, pfState.includeUtil);
    pfState.maxDepth = maxD;
    if (pfState.level > maxD) pfState.level = maxD;
    if (pfState.level < 0) pfState.level = 0;

    const sel = $("sel-pf-level");
    if (sel) {
      let opts = `<option value="0">Lv 0 / ${maxD} (Mainline)</option>`;
      for (let lv = 1; lv <= maxD; lv++) {
        const suffix = (lv === maxD && maxD > 0) ? " (Akhir)" : "";
        opts += `<option value="${lv}">Level ${lv} / ${maxD}${suffix}</option>`;
      }
      sel.innerHTML = opts;
      sel.value = String(pfState.level);
      sel.disabled = (maxD === 0);
    }
    if ($("btn-pf-lvl-dec")) $("btn-pf-lvl-dec").disabled = (pfState.level <= 0);
    if ($("btn-pf-lvl-inc")) $("btn-pf-lvl-inc").disabled = (pfState.level >= maxD);
    if ($("btn-pf-expand-all")) $("btn-pf-expand-all").disabled = (maxD === 0);
    if ($("chk-pf-inc-util")) $("chk-pf-inc-util").checked = !!pfState.includeUtil;
  }

  function applyPfExpandLevel(targetLvl) {
    const pf = state.payload && state.payload.process_flow;
    if (!pf || !pf.routines) return;
    const routines = pf.routines;
    const maxD = computePfMaxDepth(pf, pfState.includeUtil);
    pfState.maxDepth = maxD;
    const lvl = Math.max(0, Math.min(Number(targetLvl) || 0, maxD));
    pfState.level = lvl;
    pfState.expandedKeys.clear();

    if (lvl > 0) {
      function expandDfs(rKey, curDepth, pathSet) {
        if (curDepth >= lvl) return;
        const rObj = routines[rKey];
        if (!rObj) return;
        const effNodes = filterPfNodes(rObj.nodes || [], pfState.compact);
        const children = _collectPfChildRoutineKeys(effNodes, pfState.includeUtil);
        for (const ck of children) {
          if (!routines[ck] || pathSet.has(ck)) continue;
          pfState.expandedKeys.add(ck);
          const nxtPath = new Set(pathSet);
          nxtPath.add(ck);
          expandDfs(ck, curDepth + 1, nxtPath);
        }
      }

      if (pf.has_inzsr && pf.inzsr_key && routines[pf.inzsr_key]) {
        pfState.expandedKeys.add(pf.inzsr_key);
        expandDfs(pf.inzsr_key, 1, new Set([pf.inzsr_key]));
      }
      const mainKey = pf.main_key || "MAINLINE";
      if (routines[mainKey]) {
        expandDfs(mainKey, 0, new Set([mainKey]));
      }
    }
    renderProcessFlowModal();
  }

  function filterPfNodes(nodes, compact) {
    if (!Array.isArray(nodes)) return [];
    if (!compact) return nodes;
    const out = [];
    for (const nd of nodes) {
      if (["COND", "LOOP", "SELECT", "MONITOR"].includes(nd.type)) {
        let anyCh = false;
        let brs = (nd.branches || []).map(br => {
          const ch = filterPfNodes(br.children || [], true);
          if (ch.length) anyCh = true;
          return Object.assign({}, br, { children: ch });
        });
        if (!anyCh) continue;
        if (nd.type === "SELECT") brs = brs.filter(b => b.children.length > 0);
        else if (nd.type === "COND") brs = brs.filter((b, i) => i === 0 || b.children.length > 0);
        out.push(Object.assign({}, nd, { branches: brs }));
      } else if (["EXSR", "PROC", "CALL", "STOP", "JUMP"].includes(nd.type)) {
        out.push(nd);
      }
    }
    return out;
  }

  function renderSummaryBadgesHtml(summary, isUtil, callCount) {
    const pills = [];
    if (isUtil) {
      pills.push(`<span class="pf-sum-pill sp-util" title="Subroutine utilitas dipanggil ${callCount}x — tidak dibuka otomatis agar alur tetap bersih">Util · ${callCount}x</span>`);
    }
    if (summary) {
      for (const it of (summary.io || [])) {
        const cls = it.op === "WRITE" ? "sp-write" : (it.op === "UPDATE" ? "sp-upd" : (it.op === "DELETE" ? "sp-del" : ""));
        pills.push(`<span class="pf-sum-pill ${cls}">${escHtml(it.op)}: ${escHtml((it.targets || []).slice(0, 3).join(", "))}</span>`);
      }
      for (const sq of (summary.sql || [])) {
        const cls = sq.op.includes("INSERT") ? "sp-write" : (sq.op.includes("UPDATE") ? "sp-upd" : (sq.op.includes("DELETE") ? "sp-del" : ""));
        pills.push(`<span class="pf-sum-pill ${cls}">${escHtml(sq.op)}: ${escHtml((sq.targets || []).slice(0, 3).join(", "))}</span>`);
      }
      if (summary.calls && summary.calls.length) {
        pills.push(`<span class="pf-sum-pill sp-call">CALL: ${escHtml(summary.calls.slice(0, 3).join(", "))}</span>`);
      }
    }
    return pills.length ? `<span class="pf-badges">${pills.join("")}</span>` : "";
  }

  function renderPfNodesHtml(nodes, routines, stackSet) {
    const eff = filterPfNodes(nodes, pfState.compact);
    if (!eff.length) {
      return `<ul class="pf-tree"><li class="pf-node"><div class="pf-row" style="color:var(--text-dim);font-style:italic;">(Hanya manipulasi variabel / tidak ada milestone besar di level ini)</div></li></ul>`;
    }
    let html = `<ul class="pf-tree">`;
    for (const nd of eff) {
      const nt = nd.type;
      if (nt === "EXSR" || nt === "PROC") {
        const tkey = nd.target_key || "";
        const trobj = tkey ? routines[tkey] : null;
        const isExp = !!(tkey && pfState.expandedKeys.has(tkey));
        const hasBody = !!(trobj && (trobj.nodes || []).length > 0);
        const expBtn = tkey
          ? `<button type="button" class="btn pf-exp-btn" data-pf-toggle="${escHtml(tkey)}" title="${isExp ? "Lipat isi" : "Klik untuk lihat urutan langkah di dalam " + escHtml(nd.target)}">${isExp ? "▼" : "▶"}</button>`
          : "";
        const focusBtn = (trobj && trobj.block_id)
          ? `<button type="button" class="nav-mini-btn" data-pf-focus-bid="${escHtml(trobj.block_id)}" title="Buka Mode Fokus ${escHtml(nd.target)} di layar kode">◎</button>`
          : "";
        const seqChip = nd.seq ? `<span class="pf-seq" data-pf-idx="${nd.idx}" title="Lompat ke SEQ ${escHtml(nd.seq)}">${escHtml(nd.seq)}</span>` : "";
        const badges = renderSummaryBadgesHtml(trobj ? trobj.summary : null, nd.is_util, nd.call_count);

        html += `<li class="pf-node"><div class="pf-row pf-kind-exsr">
          ${expBtn}
          <span class="pf-tag pf-tag-${nt}">${nt}</span>
          <span class="pf-lbl">${escHtml(nd.target || nd.label)}</span>
          ${badges}
          <span style="margin-left:auto;display:inline-flex;align-items:center;gap:5px;">${focusBtn}${seqChip}</span>
        </div>`;

        if (isExp && trobj) {
          if (stackSet.has(tkey)) {
            html += `<ul class="pf-tree"><li class="pf-node"><div class="pf-row" style="color:var(--warn);">↻ Panggilan rekursif ke ${escHtml(nd.target)} (dihentikan agar tidak berputar)</div></li></ul>`;
          } else {
            const nextStack = new Set(stackSet);
            nextStack.add(tkey);
            html += hasBody
              ? renderPfNodesHtml(trobj.nodes || [], routines, nextStack)
              : `<ul class="pf-tree"><li class="pf-node"><div class="pf-row" style="color:var(--text-dim);font-style:italic;">(Tidak ada EXSR / CALL / I/O di dalam ${escHtml(nd.target)} — hanya olah variabel)</div></li></ul>`;
          }
        }
        html += `</li>`;
      } else if (["COND", "LOOP", "SELECT", "MONITOR"].includes(nt)) {
        const clsKind = nt === "LOOP" ? "pf-kind-loop" : "pf-kind-cond";
        const brs = nd.branches || [];
        for (const br of brs) {
          const seqChip = br.seq ? `<span class="pf-seq" data-pf-idx="${br.idx}" title="Lompat ke SEQ ${escHtml(br.seq)}">${escHtml(br.seq)}</span>` : "";
          html += `<li class="pf-node"><div class="pf-row ${clsKind}">
            <span class="pf-tag pf-tag-${nt}">${escHtml(br.op || nt)}</span>
            <span class="pf-lbl">${escHtml(br.label || "")}</span>
            <span style="margin-left:auto;">${seqChip}</span>
          </div>`;
          if (br.children && br.children.length) {
            html += renderPfNodesHtml(br.children, routines, stackSet);
          } else {
            html += `<ul class="pf-tree"><li class="pf-node"><div class="pf-row" style="color:var(--text-dim);font-size:11px;font-style:italic;">(aksi internal / assignment variabel)</div></li></ul>`;
          }
          html += `</li>`;
        }
      } else {
        const clsMap = { CALL: "pf-kind-call", IO: "pf-kind-io", SQL: "pf-kind-sql", STOP: "pf-kind-stop", JUMP: "pf-kind-jump" };
        const seqChip = nd.seq ? `<span class="pf-seq" data-pf-idx="${nd.idx}" title="Lompat ke SEQ ${escHtml(nd.seq)}">${escHtml(nd.seq)}</span>` : "";
        html += `<li class="pf-node"><div class="pf-row ${clsMap[nt] || ""}">
          <span class="pf-tag pf-tag-${nt}">${escHtml(nd.op || nt)}</span>
          <span class="pf-lbl">${escHtml(nd.label || "")}</span>
          <span style="margin-left:auto;">${seqChip}</span>
        </div></li>`;
      }
    }
    html += `</ul>`;
    return html;
  }

  function buildPfClientAsciiText() {
    const p = state.payload;
    if (!p || !p.process_flow) return "";
    const pf = p.process_flow;
    const routines = pf.routines || {};
    const lines = [
      `=== ALUR PROSES (START -> STOP) — ${p.meta.program} ===`,
      `Mode: ${pfState.compact ? "Super Ringkas (Routine & CALL)" : "Flow Besar (Mainline Spine)"}`,
      "",
      "[START]",
    ];

    function badgeTxt(sum) {
      if (!sum) return "";
      const pts = [];
      (sum.io || []).forEach(x => pts.push(`${x.op}: ${(x.targets || []).slice(0, 3).join(", ")}`));
      (sum.sql || []).forEach(x => pts.push(`${x.op}: ${(x.targets || []).slice(0, 3).join(", ")}`));
      if (sum.calls && sum.calls.length) pts.push(`CALL: ${sum.calls.slice(0, 3).join(", ")}`);
      return pts.join(" · ");
    }

    function walk(nodes, indent, stackSet) {
      const eff = filterPfNodes(nodes, pfState.compact);
      eff.forEach((nd, i) => {
        const last = i === eff.length - 1;
        const ch = last ? "└─ " : "├─ ";
        const pad = indent + (last ? "   " : "│  ");
        if (nd.type === "EXSR" || nd.type === "PROC") {
          const trobj = nd.target_key ? routines[nd.target_key] : null;
          const bt = badgeTxt(trobj ? trobj.summary : null);
          const ut = nd.is_util ? ` [Util · ${nd.call_count}x]` : "";
          lines.push(`${indent}${ch}[SEQ ${nd.seq}] [${nd.type}] ${nd.target}${ut}${bt ? " · " + bt : ""}`);
          if (nd.target_key && pfState.expandedKeys.has(nd.target_key) && trobj) {
            if (stackSet.has(nd.target_key)) lines.push(`${pad}└─ (↻ rekursif)`);
            else {
              const ns = new Set(stackSet); ns.add(nd.target_key);
              walk(trobj.nodes || [], pad, ns);
            }
          }
        } else if (["COND", "LOOP", "SELECT", "MONITOR"].includes(nd.type)) {
          (nd.branches || []).forEach((br) => {
            lines.push(`${indent}${ch}[SEQ ${br.seq}] [${br.op}] ${br.label}`);
            if (br.children && br.children.length) walk(br.children, pad, stackSet);
          });
        } else {
          lines.push(`${indent}${ch}[SEQ ${nd.seq}] [${nd.type}] ${nd.label}`);
        }
      });
    }

    if (pf.has_inzsr && routines[pf.inzsr_key]) {
      const inz = routines[pf.inzsr_key];
      const bt = badgeTxt(inz.summary);
      lines.push(`  ├─ [INIT] ${inz.name} (SEQ ${inz.seq})${bt ? " · " + bt : ""}`);
      if (pfState.expandedKeys.has(pf.inzsr_key)) walk(inz.nodes || [], "  │  ", new Set([pf.inzsr_key]));
    }
    const mainR = routines[pf.main_key || "MAINLINE"] || {};
    walk(mainR.nodes || [], "  ", new Set([pf.main_key || "MAINLINE"]));
    lines.push("[STOP]");
    return lines.join("\n") + "\n";
  }

  function renderProcessFlowModal() {
    const p = state.payload;
    if (!p || !p.process_flow) return;
    const pf = p.process_flow;
    const routines = pf.routines || {};

    $("pftab-spine").classList.toggle("active", !pfState.compact);
    $("pftab-compact").classList.toggle("active", pfState.compact);

    const entryLbl = pf.entry_mode === "LINEAR_MAIN" ? `Linear Main (${pf.entry_proc})` : `Cycle Main${pf.has_inzsr ? " + *INZSR" : ""}`;
    const utilCnt = Object.values(routines).filter(r => r.is_util).length;
    syncPfLevelControls(pf);
    $("pf-meta-info").textContent = `${entryLbl} · ${Object.keys(routines).length} rutin · ${pfState.maxDepth} Lv · ${utilCnt} Util`;

    let html = `<div><span class="pf-pill-cap pf-start">▶ START · ${escHtml(p.meta.program)} (${escHtml(entryLbl)})</span></div>`;

    // Langkah 1: *INZSR (jika ada)
    if (pf.has_inzsr && routines[pf.inzsr_key]) {
      const inz = routines[pf.inzsr_key];
      const isExp = pfState.expandedKeys.has(pf.inzsr_key);
      const badges = renderSummaryBadgesHtml(inz.summary, false, 1);
      const focusBtn = inz.block_id ? `<button type="button" class="nav-mini-btn" data-pf-focus-bid="${escHtml(inz.block_id)}" title="Fokus *INZSR">◎</button>` : "";
      html += `<ul class="pf-tree"><li class="pf-node"><div class="pf-row pf-kind-init">
        <button type="button" class="btn pf-exp-btn" data-pf-toggle="${escHtml(pf.inzsr_key)}" title="Buka / Lipat isi *INZSR">${isExp ? "▼" : "▶"}</button>
        <span class="pf-tag pf-tag-INIT">INIT</span>
        <span class="pf-lbl">${escHtml(inz.name)} (Otomatis dijalankan pertama)</span>
        ${badges}
        <span style="margin-left:auto;display:inline-flex;align-items:center;gap:5px;">${focusBtn}<span class="pf-seq" data-pf-idx="${inz.idx}">${escHtml(inz.seq)}</span></span>
      </div>`;
      if (isExp) {
        html += renderPfNodesHtml(inz.nodes || [], routines, new Set([pf.inzsr_key]));
      }
      html += `</li></ul>`;
    }

    // Langkah Utama: MAINLINE (atau Linear Main Proc)
    const mainKey = pf.main_key || "MAINLINE";
    const mainR = routines[mainKey] || { nodes: [] };
    html += renderPfNodesHtml(mainR.nodes || [], routines, new Set([mainKey]));

    html += `<div style="margin-top:6px;"><span class="pf-pill-cap pf-stop">⏹ STOP · Selesai Eksekusi</span></div>`;

    // Error Handlers (*PSSR / INFSR) terpisah
    const errs = pf.error_handlers || [];
    if (errs.length) {
      html += `<div class="pf-err-box"><div class="pf-err-title">⚠ Error / Exception Handlers (Dipicu Hanya Saat Error Runtime)</div><ul class="pf-tree" style="margin-left:4px;">`;
      for (const eh of errs) {
        const erobj = routines[eh.key];
        const isExp = pfState.expandedKeys.has(eh.key);
        const badges = renderSummaryBadgesHtml(erobj ? erobj.summary : null, false, 0);
        html += `<li class="pf-node"><div class="pf-row pf-kind-stop">
          <button type="button" class="btn pf-exp-btn" data-pf-toggle="${escHtml(eh.key)}">${isExp ? "▼" : "▶"}</button>
          <span class="pf-tag pf-tag-STOP">${escHtml(eh.kind)}</span>
          <span class="pf-lbl">${escHtml(eh.name)}</span>
          ${badges}
          <span style="margin-left:auto;"><span class="pf-seq" data-pf-idx="${eh.idx}">${escHtml(eh.seq)}</span></span>
        </div>`;
        if (isExp && erobj) {
          html += renderPfNodesHtml(erobj.nodes || [], routines, new Set([eh.key]));
        }
        html += `</li>`;
      }
      html += `</ul></div>`;
    }

    $("pf-body").innerHTML = html;
  }

  async function downloadProcessFlowExport(kind) {
    if (!state.payload) return;
    const progLbl = (state.payload.meta && state.payload.meta.program) || "RPGSRC";
    const expParam = Array.from(pfState.expandedKeys).join(",");
    const compParam = pfState.compact ? "1" : "0";

    if (OFFLINE_MODE) {
      if (kind === "txt") {
        const fn = buildClientFilename(progLbl, "alur_proses", "txt");
        triggerBlobDownload(buildPfClientAsciiText(), fn, "text/plain;charset=utf-8");
        showToast(`Mengunduh ${fn}`);
      } else {
        showToast("Unduh .MMD / .DRAWIO dari Alur Proses tersedia di mode server online.");
      }
      return;
    }

    let urlPath = "";
    let fallbackName = "";
    if (kind === "txt") {
      urlPath = `/api/export/process.txt?compact=${compParam}&expanded=${encodeURIComponent(expParam)}`;
      fallbackName = buildClientFilename(progLbl, "alur_proses", "txt");
    } else if (kind === "mermaid") {
      urlPath = `/api/export/mermaid?mode=process&compact=${compParam}&expanded=${encodeURIComponent(expParam)}`;
      fallbackName = buildClientFilename(progLbl, "process", "mmd");
    } else {
      urlPath = `/api/export/drawio?mode=process&compact=${compParam}&expanded=${encodeURIComponent(expParam)}`;
      fallbackName = buildClientFilename(progLbl, "process", "drawio");
    }

    try {
      const r = await apiFetch(urlPath);
      if (!r.ok) { showToast("Gagal mengunduh Alur Proses."); return; }
      const blob = await r.res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fallbackName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(`Berhasil mengunduh ${fallbackName}`);
    } catch (e) {
      showToast(`Gagal mengunduh: ${e}`);
    }
  }

  /* ==============================================================
     MINI-APP MODAL SPEK DS READER (MULTI-SELECT, ON-DEMAND & EXPORT)
     ============================================================== */
  const dsState = {
    catalog: [],
    selectedIds: new Set(),
    resolvedMap: new Map(),  // id -> spec dict
    tab: "table",            // "table" | "json"
    filter: "",
    resolving: false,
  };

  function wildcardMatch(text, pattern) {
    const t = (text || "").toUpperCase();
    const p = (pattern || "").trim().toUpperCase();
    if (!p) return true;
    if (!p.includes("*") && !p.includes("?")) return t.includes(p);
    const reStr = "^" + p.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$";
    try { return new RegExp(reStr).test(t); } catch (_) { return t.includes(p); }
  }

  function syncDsCatalogFromList(catList, resetSelection = false) {
    dsState.catalog = Array.isArray(catList) ? catList : [];
    for (const c of dsState.catalog) {
      if (c.spec) {
        dsState.resolvedMap.set(c.id, Object.assign({
          id: c.id, program: c.program, ds_key: c.ds_key,
          dim: c.dim, occurs: c.occurs,
        }, c.spec));
      }
    }
    const validIds = new Set(dsState.catalog.map(c => c.id));
    if (resetSelection) {
      dsState.selectedIds.clear();
    } else {
      for (const sid of Array.from(dsState.selectedIds)) {
        if (!validIds.has(sid)) dsState.selectedIds.delete(sid);
      }
    }
    $("cnt-ds").textContent = String(dsState.catalog.length);
    if (OFFLINE_MODE) {
      $("btn-ds-spec").disabled = dsState.catalog.length === 0;
    } else {
      $("btn-ds-spec").disabled = !state.connected && dsState.catalog.length === 0;
    }
  }

  function getFilteredDsCatalog() {
    const q = (dsState.filter || "").trim();
    if (!q) return dsState.catalog;
    return dsState.catalog.filter(c => {
      const shortNm = (c.ds_key || "").split(".").pop();
      return wildcardMatch(c.ds_key, q) || wildcardMatch(shortNm, q) || wildcardMatch(c.program, q);
    });
  }

  function renderDsCatalogList() {
    const listEl = $("ds-cat-list");
    const items = getFilteredDsCatalog();
    $("ds-sel-count").textContent = `${dsState.selectedIds.size} dipilih`;
    $("ds-exp-lbl").textContent = `Export DS Terpilih (${dsState.selectedIds.size}):`;
    const hasSel = dsState.selectedIds.size > 0;
    $("btn-ds-exp-txt").disabled = !hasSel;
    $("btn-ds-exp-json").disabled = !hasSel;
    $("btn-ds-exp-xlsx").disabled = !hasSel;
    $("btn-ds-exp-csv").disabled = !hasSel;
    $("btn-ds-copy-txt").disabled = !hasSel;
    $("btn-ds-copy-json").disabled = !hasSel;

    if (!dsState.catalog.length) {
      listEl.innerHTML = `<div style="color:var(--text-dim);font-size:11.5px;padding:12px;">Belum ada DS di katalog. Buka program di Flow Reader atau masukkan nama Object di bar atas lalu klik <strong>+ Muat / Tambah</strong>.</div>`;
      return;
    }
    if (!items.length) {
      listEl.innerHTML = `<div style="color:var(--text-dim);font-size:11.5px;padding:12px;">Tidak ada DS yang cocok dengan filter "${escHtml(dsState.filter)}".</div>`;
      return;
    }

    let html = "";
    for (const c of items) {
      const isSel = dsState.selectedIds.has(c.id);
      const badge = c.needs_db
        ? `<span class="pill pill-warn" title="Tarik LIKE / EXTNAME / PF via DSPPGMREF + SYSCOLUMNS saat dipilih">On-Demand*</span>`
        : `<span class="pill pill-aktif">${c.total_length} B</span>`;
      const fCntTxt = c.needs_db ? `${c.field_count || "PF"}* fld` : `${c.field_count} fld`;
      html += `<div class="ds-cat-item ${isSel ? "selected" : ""}" data-ds-id="${escHtml(c.id)}">
        <input type="checkbox" ${isSel ? "checked" : ""} data-ds-chk="${escHtml(c.id)}" />
        <div class="ds-cat-info">
          <div class="ds-cat-name">${escHtml(c.ds_key)}</div>
          <div class="ds-cat-meta">
            <span>${escHtml(c.program)}</span>
            <span>· ${escHtml(fCntTxt)}</span>
            ${badge}
          </div>
        </div>
      </div>`;
    }
    listEl.innerHTML = html;
  }

  function buildDsClientTableText(specs) {
    const blocks = [];
    for (const sp of specs) {
      const lines = [
        `=== DS: ${sp.ds_key} | Program: ${sp.program} | Fields: ${sp.field_count} | Total Length: ${sp.total_length} ===`,
        "No | Field Name | Type | Length | Start | End | Description",
      ];
      (sp.rows || []).forEach((r, i) => {
        lines.push(`${i + 1} | ${r.field} | ${r.type} | ${r.length} | ${r.start} | ${r.end} | ${r.desc || ""}`);
      });
      if (sp.warnings && sp.warnings.length) {
        lines.push("[!] GAP/OVERLAP: " + sp.warnings.join(" ; "));
      }
      blocks.push(lines.join("\n"));
    }
    return blocks.join("\n\n") + "\n";
  }

  function buildDsClientJsonText(specs) {
    return specs.map(sp => `// DS: ${sp.ds_key} (${sp.program})\n` + JSON.stringify(sp.json_data || {}, null, 2)).join("\n\n") + "\n";
  }

  function renderDsPreview() {
    $("dstab-table").classList.toggle("active", dsState.tab === "table");
    $("dstab-json").classList.toggle("active", dsState.tab === "json");
    const body = $("ds-preview-body");

    if (dsState.resolving) {
      body.innerHTML = `<div style="color:var(--accent);padding:24px;text-align:center;">⏳ Menarik definisi field LIKE / EXTNAME dari AS/400 (On-Demand SYSCOLUMNS)…</div>`;
      return;
    }

    const selSpecs = [];
    for (const c of dsState.catalog) {
      if (dsState.selectedIds.has(c.id)) {
        const sp = dsState.resolvedMap.get(c.id);
        if (sp) selSpecs.push(sp);
      }
    }

    if (!selSpecs.length) {
      body.innerHTML = `<div style="color:var(--text-dim);padding:24px;text-align:center;">Centang satu atau beberapa DS di panel kiri untuk melihat spek posisi, validasi GAP/OVERLAP, dan JSON payload.</div>`;
      return;
    }

    if (dsState.tab === "json") {
      let html = "";
      for (const sp of selSpecs) {
        html += `<div class="ds-spec-card">
          <div class="ds-spec-card-hdr">
            <span class="ds-spec-card-title">${escHtml(sp.ds_key)}</span>
            <span class="ds-spec-card-meta">${escHtml(sp.program)} · ${sp.field_count} fields · Total ${sp.total_length} byte</span>
          </div>
          <div style="padding:10px;"><pre class="ds-json-pre" style="margin:0;">${escHtml(JSON.stringify(sp.json_data || {}, null, 2))}</pre></div>
        </div>`;
      }
      body.innerHTML = html;
      return;
    }

    let html = "";
    for (const sp of selSpecs) {
      const multTxt = sp.occurs > 1 ? ` · Occurs ${sp.occurs}` : (sp.dim > 1 ? ` · Dim ${sp.dim}` : "");
      let intBanner = `<div class="ds-int-banner ds-int-ok">✔ Integritas Posisi: Rapi (tidak ada GAP maupun OVERLAP).</div>`;
      if (sp.warnings && sp.warnings.length) {
        intBanner = `<div class="ds-int-banner ds-int-warn"><strong>⚠ CATATAN INTEGRITAS POSISI (GAP / OVERLAP):</strong><ul>`
          + sp.warnings.map(w => `<li>${escHtml(w)}</li>`).join("") + `</ul></div>`;
      }

      let rowsHtml = "";
      if (sp.rows && sp.rows.length) {
        sp.rows.forEach((r, idx) => {
          rowsHtml += `<tr>
            <td class="num">${idx + 1}</td>
            <td><strong>${escHtml(r.field)}</strong></td>
            <td>${escHtml(r.type)}</td>
            <td class="num">${escHtml(r.length)}</td>
            <td class="num">${escHtml(r.start)}</td>
            <td class="num">${escHtml(r.end)}</td>
            <td style="font-family:var(--font-ui);color:var(--text-muted);">${escHtml(r.desc || "")}</td>
          </tr>`;
        });
      } else {
        rowsHtml = `<tr><td colspan="7" style="color:var(--text-dim);text-align:center;">(Tidak ada field pada DS ini)</td></tr>`;
      }

      html += `<div class="ds-spec-card">
        <div class="ds-spec-card-hdr">
          <span class="ds-spec-card-title">${escHtml(sp.ds_key)}</span>
          <span class="ds-spec-card-meta">${escHtml(sp.program)} · ${sp.field_count} fields · Total Length: ${sp.total_length}${escHtml(multTxt)}</span>
        </div>
        ${intBanner}
        <div style="overflow-x:auto;">
          <table class="ds-spec-tbl">
            <thead><tr><th class="num">No</th><th>Field Name</th><th>Type</th><th class="num">Length</th><th class="num">Start</th><th class="num">End</th><th>Description</th></tr></thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      </div>`;
    }
    body.innerHTML = html;
  }

  async function resolveSelectedDsSpecs() {
    const ids = Array.from(dsState.selectedIds);
    if (!ids.length) {
      renderDsCatalogList();
      renderDsPreview();
      return;
    }

    const needFetch = ids.some(id => {
      const cat = dsState.catalog.find(c => c.id === id);
      return !dsState.resolvedMap.has(id) || (cat && cat.needs_db);
    });

    if (!needFetch || OFFLINE_MODE) {
      renderDsCatalogList();
      renderDsPreview();
      return;
    }

    const seq = ++state.reqSeq.dsResolve;
    dsState.resolving = true;
    renderDsCatalogList();
    renderDsPreview();
    try {
      if (state.activeSyncPromise) {
        try { await state.activeSyncPromise; } catch (_) {}
      }
      const r = await apiFetch("/api/ds/resolve", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ids }),
        abortKey: "dsResolve",
      });
      if (r.aborted || seq !== state.reqSeq.dsResolve) return;
      if (r.ok && r.data && r.data.ok) {
        for (const sp of (r.data.specs || [])) {
          dsState.resolvedMap.set(sp.id, sp);
        }
        syncDsCatalogFromList(r.data.catalog || dsState.catalog, false);
      } else if (r.data && r.data.connection_lost) {
        updateConnUI({ connected: false });
        showToast(r.data.error || "Koneksi AS/400 terputus.");
      } else {
        showToast((r.data && r.data.error) || "Gagal menarik definisi DS.");
      }
    } catch (e) {
      if (seq === state.reqSeq.dsResolve) showToast("Gagal menghubungi server saat resolve DS.");
    } finally {
      if (seq === state.reqSeq.dsResolve) {
        dsState.resolving = false;
        renderDsCatalogList();
        renderDsPreview();
      }
    }
  }

  async function openDsModal() {
    const frontLibs = ($("inp-libs") && $("inp-libs").value || "").trim();
    const frontObj = ($("inp-obj") && $("inp-obj").value || "").trim();
    if (frontLibs) {
      $("ds-inp-libs").value = frontLibs;
    }
    if (frontObj && !$("ds-inp-obj").value.trim()) {
      $("ds-inp-obj").value = frontObj;
    }
    $("ds-modal").classList.add("open");
    if (!OFFLINE_MODE && state.connected && !dsState.catalog.length) {
      try {
        const r = await apiFetch("/api/ds/catalog");
        if (r.ok && r.data && r.data.ok) {
          syncDsCatalogFromList(r.data.catalog || [], false);
        }
      } catch (_) {}
    }
    if (dsState.catalog.length === 1 && dsState.selectedIds.size === 0) {
      dsState.selectedIds.add(dsState.catalog[0].id);
    }
    renderDsCatalogList();
    if (dsState.selectedIds.size > 0) {
      await resolveSelectedDsSpecs();
    } else {
      renderDsPreview();
    }
  }

  async function downloadDsExport(fmt) {
    const ids = Array.from(dsState.selectedIds);
    if (!ids.length) {
      showToast("Pilih minimal 1 DS terlebih dahulu.");
      return;
    }

    if (OFFLINE_MODE) {
      const selSpecs = dsState.catalog.filter(c => dsState.selectedIds.has(c.id)).map(c => dsState.resolvedMap.get(c.id)).filter(Boolean);
      if (!selSpecs.length) return;
      const progLbl = selSpecs[0].program || ((state.payload && state.payload.meta && state.payload.meta.program) || "RPGSRC");
      const infoDs = selSpecs.length === 1 ? selSpecs[0].ds_key : `DS_${selSpecs.length}`;
      if (fmt === "json") {
        const fn = buildClientFilename(progLbl, infoDs, "json.txt");
        triggerBlobDownload(buildDsClientJsonText(selSpecs), fn, "text/plain;charset=utf-8");
        showToast(`Mengunduh ${fn}`);
      } else if (fmt === "csv") {
        const lines = ["DS Name,No,Field Name,Type,Length,Start,End,Description"];
        for (const sp of selSpecs) {
          (sp.rows || []).forEach((r, idx) => {
            const esc = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
            lines.push([sp.ds_key, idx + 1, r.field, r.type, r.length, r.start, r.end, r.desc || ""].map(esc).join(","));
          });
        }
        const fn = buildClientFilename(progLbl, infoDs, "csv");
        triggerBlobDownload(lines.join("\r\n") + "\r\n", fn, "text/csv;charset=utf-8");
        showToast(`Mengunduh ${fn}`);
      } else {
        const fn = buildClientFilename(progLbl, infoDs, "txt");
        triggerBlobDownload(buildDsClientTableText(selSpecs), fn, "text/plain;charset=utf-8");
        showToast(`Mengunduh ${fn}`);
      }
      return;
    }

    try {
      const r = await apiFetch("/api/ds/export", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ids, format: fmt }),
      });
      if (!r.ok) {
        showToast("Gagal mengekspor DS Spec.");
        return;
      }
      const blob = await r.res.blob();
      const disp = r.res.headers.get("content-disposition") || "";
      const m = disp.match(/filename="([^"]+)"/);
      const fname = m ? m[1] : `ds_spec.${fmt === "json" ? "txt" : fmt}`;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(`Berhasil mengunduh ${fname}`);
    } catch (err) {
      showToast(`Gagal export DS: ${err}`);
    }
  }

  function pushJumpHistory(fromIdx) {
    if (fromIdx >= 0) {
      state.jumpHistory.push({ idx: fromIdx, bid: state.selectedBlockId, tab: state.tab });
      $("btn-back").disabled = false;
    }
  }

  function jumpToRoutine(kind, name, fromIdx) {
    const up = (name || "").toUpperCase();
    const target = kind === "SR" ? state.srMap.get(up) : state.procMap.get(up);
    if (!target) {
      showToast(`${kind} '${up}' tidak ditemukan di source aktif.`);
      return;
    }
    pushJumpHistory(fromIdx);
    if (state.tab !== "clean") switchTab("clean");
    ensureLineVisible(target.idx);
    highlightBlock(target.block_id, target.idx, true);
    showToast(`Lompat ke ${kind} ${up} (SEQ ${target.seq})`);
  }

  function syncServerActiveCache(libs, obj, srcf = "") {
    const p = (async () => {
      try {
        const r = await apiFetch("/api/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ libraries: libs, object: obj, src_file: srcf || "", activate_only: true }),
        });
        if (r.ok && r.data && r.data.cache_miss) {
          // Server LRU sempat menggusur entri ini — re-sync diam-diam agar Export/Spek DS tetap sinkron
          await apiFetch("/api/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ libraries: libs, object: obj, src_file: srcf || "" }),
          });
        }
      } catch (_) {}
    })();
    state.activeSyncPromise = p;
    p.finally(() => {
      if (state.activeSyncPromise === p) state.activeSyncPromise = null;
    });
    return p;
  }

  async function executeAnalyze(libsVal, objVal, pushCallerSnap = null, restoreLineIdx = -1, forceRefresh = false, srcFileVal = null) {
    if (OFFLINE_MODE) return false;
    if (!state.connected) {
      $("login-modal").classList.add("open");
      return false;
    }
    const libs = (libsVal || "").trim();
    const obj = (objVal || "").trim();
    const srcf = (srcFileVal !== null ? String(srcFileVal || "") : ($("inp-srcf") && $("inp-srcf").value || "")).trim().toUpperCase();
    if (!obj) {
      setProcessStatus("Masukkan nama Object / Member Program terlebih dahulu.", "error");
      showToast("Masukkan nama Object / Member Program terlebih dahulu.");
      return false;
    }

    // Simpan posisi baris terakhir program yang sedang dibuka sebelum berpindah
    saveCurrentProgViewState();
    const seq = ++state.reqSeq.analyze;

    // v8.3: Cek RAM Cache browser terlebih dahulu -> pindah source INSTAN (<10 ms, 0 query AS/400)
    const cacheObjKey = srcf ? `${obj}::${srcf}` : obj;
    if (forceRefresh) {
      evictClientCachedProg(libs, cacheObjKey);
    } else {
      const cachedHit = getClientCachedProg(libs, cacheObjKey);
      if (cachedHit) {
        const prevCtrl = activeAbortCtrls.get("analyze");
        if (prevCtrl) { try { prevCtrl.abort(); } catch (_) {} }
        const ent = cachedHit.entry;
        if (pushCallerSnap) state.progHistory.push(pushCallerSnap);
        state.activeCacheKey = cachedHit.key;
        $("inp-libs").value = libs || ent.libs;
        $("inp-obj").value = obj;
        if ($("inp-srcf")) $("inp-srcf").value = srcf;
        pushObjHistory(obj, libs || ent.libs, ent.program);
        loadPayload(ent.payload);
        const tgtLine = restoreLineIdx >= 0 ? restoreLineIdx : ent.lastLineIdx;
        if (tgtLine >= 0 && state.payload && state.payload.lines && state.payload.lines[tgtLine]) {
          ensureLineVisible(tgtLine);
          const rl = state.payload.lines[tgtLine];
          highlightBlock(rl ? (rl.block_id || rl.owner_block_id || "") : "", tgtLine, true);
        }
        updateRamCacheBadge();
        // Sinkronkan sesi aktif di server (ringan ~1 ms) agar Export & Spek DS ikut pindah ke program ini
        syncServerActiveCache(libs || ent.libs, obj, srcf);
        const ramMsg = `⚡ Instan dari RAM Cache: ${ent.program} (0 query AS/400 · klik ↻ untuk refresh)`;
        setProcessStatus(ramMsg, "ok");
        showToast(ramMsg);
        return true;
      }
    }

    const btn = $("btn-analyze");
    const btnStop = $("btn-analyze-stop");
    const btnRef = $("btn-analyze-refresh");
    btn.disabled = true;
    if (btnStop) btnStop.style.display = "inline-flex";
    if (btnRef) btnRef.disabled = true;
    btn.textContent = forceRefresh ? "Refresh…" : "Menganalisis…";
    setProcessStatus(
      srcf
        ? `[Proses] Membaca langsung ${libs || "*LIBL"}/${srcf}(${obj}) tanpa object meta…`
        : `[Proses] Memeriksa & membaca ${obj}…`,
      "busy"
    );
    try {
      const r = await apiFetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ libraries: libs, object: obj, src_file: srcf, force_refresh: !!forceRefresh }),
        abortKey: "analyze",
      });
      if (r.aborted || seq !== state.reqSeq.analyze) return false;
      if (r.ok && r.data.ok) {
        if (pushCallerSnap) state.progHistory.push(pushCallerSnap);
        $("inp-libs").value = libs;
        $("inp-obj").value = obj;
        if ($("inp-srcf")) $("inp-srcf").value = srcf;
        pushObjHistory(obj, libs, r.data.payload.meta.program);
        putClientCachedProg(libs, cacheObjKey, r.data.payload);
        loadPayload(r.data.payload);
        if (restoreLineIdx >= 0) {
          ensureLineVisible(restoreLineIdx);
          const rl = state.payload && state.payload.lines[restoreLineIdx];
          highlightBlock(rl ? (rl.block_id || rl.owner_block_id || "") : "", restoreLineIdx, true);
        }
        const st = r.data.payload.stats;
        let doneMsg = "";
        if (r.data.from_shared_cache) {
          doneMsg = `⚡ Dimuat dari Shared RAM Server (Tim LAN): ${r.data.payload.meta.program} (0 query AS/400)`;
        } else if (r.data.from_cache) {
          doneMsg = `⚡ Dimuat dari RAM Server: ${r.data.payload.meta.program} (0 query AS/400)`;
        } else {
          doneMsg = `Selesai: ${r.data.payload.meta.program} (${st.active} aktif, ${st.deleted} dibuang, ${st.soft_unused_items || 0} unused decl, ${st.warnings || 0} warn) · Tersimpan di RAM.`;
        }
        setProcessStatus(doneMsg, "ok");
        showToast(doneMsg);
        return true;
      } else {
        if (r.status === 403 && r.data && r.data.session_expired) {
          state.progMemCache.clear();
          state.activeCacheKey = "";
          updateRamCacheBadge();
          handleSessionExpired("Sesi kadaluarsa (idle timeout). Tekan F5 untuk membuka sesi baru.");
        } else if (r.data && r.data.connection_lost) {
          state.progMemCache.clear();
          state.activeCacheKey = "";
          updateRamCacheBadge();
          updateConnUI({ connected: false });
          $("login-err").textContent = r.data.error || "Koneksi terputus. Silakan login ulang.";
          $("login-modal").classList.add("open");
        }
        const errMsg = (r.data && r.data.error) || "Gagal menganalisis source.";
        setProcessStatus(errMsg, "error");
        showToast(errMsg);
        return false;
      }
    } catch (e) {
      if (seq === state.reqSeq.analyze) {
        const msg = `Kesalahan memproses respons: ${e && e.message ? e.message : e}`;
        setProcessStatus(msg, "error");
        showToast(msg);
      }
      return false;
    } finally {
      if (seq === state.reqSeq.analyze) {
        btn.disabled = false;
        btn.textContent = "Baca Source";
        if (btnStop) btnStop.style.display = "none";
        updateRamCacheBadge();
      }
    }
  }

  if ($("btn-analyze-stop")) {
    $("btn-analyze-stop").addEventListener("click", () => {
      state.reqSeq.analyze++;
      const ctrl = activeAbortCtrls.get("analyze");
      if (ctrl) {
        try { ctrl.abort(); } catch (_) {}
      }
      const btn = $("btn-analyze");
      const btnStop = $("btn-analyze-stop");
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Baca Source";
      }
      if (btnStop) btnStop.style.display = "none";
      updateRamCacheBadge();
      setProcessStatus("⏹ Proses dihentikan manual. Siap untuk pencarian baru.", "");
    });
  }

  async function drillDownProgram(targetPgm, fromIdx = -1, fromSeq = "") {
    if (OFFLINE_MODE || !state.connected || !targetPgm) {
      if (!state.connected) showToast("Silakan Login AS/400 terlebih dahulu untuk Drill-Down CALL.");
      return false;
    }
    const curLibs = ($("inp-libs").value || ($("rel-inp-libs") && $("rel-inp-libs").value) || "").trim();
    const curObj = ($("inp-obj").value || "").trim();
    const curSrcf = ($("inp-srcf") && $("inp-srcf").value || "").trim().toUpperCase();
    const curProg = (state.payload && state.payload.meta && state.payload.meta.program) || curObj;
    const snap = curProg ? {
      libs: curLibs,
      obj: curObj || curProg,
      srcf: curSrcf,
      program: curProg,
      lineIdx: fromIdx >= 0 ? fromIdx : state.selectedLineIdx,
      seq: fromSeq || (fromIdx >= 0 && state.payload && state.payload.lines[fromIdx] ? state.payload.lines[fromIdx].seq : ""),
    } : null;
    const nextObj = String(targetPgm).replace(/^\*LIBL\//i, "").trim().toUpperCase();
    const wasCached = !!getClientCachedProg(curLibs, nextObj);
    const ok = await executeAnalyze(curLibs, nextObj, snap, -1, false, "");
    if (ok) {
      showToast(wasCached ? `⚡ Drill-Down instan (RAM): ${nextObj}` : `Drill-Down ke program ${nextObj} (tersimpan di RAM)`);
    }
    return ok;
  }

  async function returnToProgramHistory(posIdx) {
    if (!state.progHistory.length) return;
    const idx = Math.max(0, Math.min(posIdx, state.progHistory.length - 1));
    const target = state.progHistory[idx];
    state.progHistory = state.progHistory.slice(0, idx);
    const retCacheKey = target.srcf ? `${target.obj}::${target.srcf}` : target.obj;
    const wasCached = !!getClientCachedProg(target.libs, retCacheKey);
    const ok = await executeAnalyze(target.libs, target.obj, null, target.lineIdx, false, target.srcf || "");
    if (ok) {
      showToast(`${wasCached ? "⚡ " : ""}Kembali ke ${target.program}${target.seq ? " (SEQ " + target.seq + ")" : ""}${wasCached ? " (RAM)" : ""}`);
    }
  }

  function jumpBack() {
    if (state.jumpHistory.length) {
      const prev = state.jumpHistory.pop();
      $("btn-back").disabled = (state.jumpHistory.length === 0 && state.progHistory.length === 0);
      if (prev.tab !== state.tab) switchTab(prev.tab);
      ensureLineVisible(prev.idx);
      highlightBlock(prev.bid, prev.idx, true);
      return;
    }
    if (state.progHistory.length) {
      returnToProgramHistory(state.progHistory.length - 1);
    }
  }

  function applyAuditBannerVisibility() {
    const isAudit = state.tab === "audit";
    const btnTag = $("btn-toggle-audit-tag");
    if (btnTag) {
      btnTag.style.display = (isAudit && state.payload) ? "" : "none";
      btnTag.classList.toggle("active", state.hideAuditBanners);
      btnTag.textContent = state.hideAuditBanners ? "👁 Tampilkan Tag Hapus" : "👁 Sembunyikan Tag Hapus";
    }
    const banners = $("code-scroll").querySelectorAll(".del-banner");
    const hideForFilter = !!(state.searchFilterMode && state.searchQuery);
    for (const b of banners) {
      b.classList.toggle("filter-hidden", hideForFilter);
      b.classList.toggle("banner-hidden", state.hideAuditBanners);
    }
  }

  function runSearch(jumpFirst = true) {
    const q = ($("inp-search").value || "").trim().toLowerCase();
    state.searchQuery = q;
    state.searchHits = [];
    state.searchPos = -1;

    for (const [idx, el] of state.rowMap.entries()) {
      el.classList.remove("search-match", "filter-hidden");
      if (!q) continue;
      const hay = state.lineSearchText.get(idx) ?? el.textContent.toLowerCase();
      const hit = hay.includes(q);
      if (hit) {
        el.classList.add("search-match");
        state.searchHits.push(idx);
      } else if (state.searchFilterMode) {
        el.classList.add("filter-hidden");
      }
    }

    applyAuditBannerVisibility();

    if (state.searchHits.length && jumpFirst) {
      state.searchPos = 0;
      goToSearchHit(0);
    } else {
      $("search-meta").textContent = `${state.searchHits.length ? (state.searchPos >= 0 ? state.searchPos + 1 : 0) : 0}/${state.searchHits.length}`;
    }
  }

  function goToSearchHit(pos) {
    if (!state.searchHits.length) {
      $("search-meta").textContent = "0/0";
      return;
    }
    const n = state.searchHits.length;
    state.searchPos = ((pos % n) + n) % n;
    const idx = state.searchHits[state.searchPos];
    ensureLineVisible(idx);
    const el = state.rowMap.get(idx);
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "center" });
      const bid = el.dataset.bid || el.dataset.obid || "";
      highlightBlock(bid, idx, false);
    }
    $("search-meta").textContent = `${state.searchPos + 1}/${n}`;
  }

  function switchTab(tab) {
    state.tab = tab;
    $("tab-clean").classList.toggle("active", tab === "clean");
    $("tab-audit").classList.toggle("active", tab === "audit");
    renderCodeCanvas();
  }

  function updateToggleButtons() {
    const p = state.payload;
    const unusedCnt = p ? (p.stats.soft_unused_items || 0) : 0;
    const btnU = $("btn-toggle-unused");
    btnU.classList.toggle("active", state.hideUnused);
    $("lbl-toggle-unused").textContent = state.hideUnused ? "Tampilkan Unused" : "Sembunyikan Unused";
    $("cnt-unused").textContent = String(unusedCnt);

    const btnD = $("btn-toggle-decl");
    btnD.classList.toggle("active", state.hideDecl);
    $("lbl-toggle-decl").textContent = state.hideDecl ? "Tampilkan H/F/D" : "Sembunyikan H/F/D";
  }

  function loadPayload(payload) {
    state.payload = payload;
    state.selectedBlockId = "";
    state.selectedLineIdx = -1;
    state.wuVarName = "";
    state.hideUnused = false;
    state.hideDecl = false;
    state.focusBlockId = "";
    $("focus-banner").classList.remove("show");
    state.collapsedBlocks.clear();
    state.jumpHistory = [];
    $("btn-back").disabled = (state.progHistory.length === 0);

    $("cnt-clean").textContent = String(payload.stats.active);
    $("cnt-audit").textContent = String(payload.stats.total);
    const descHtml = payload.meta.obj_desc ? `<span style="color:var(--accent);" title="Deskripsi Objek (OBJECT_STATISTICS)">${escHtml(payload.meta.obj_desc)}</span>` : "";
    $("meta-inline").innerHTML = `<span><strong>${escHtml(payload.meta.program)}</strong></span>${descHtml}<span>${escHtml(payload.meta.source)}</span>`;

    const crudCnt = ((payload.impact && payload.impact.crud) || []).length;
    const callCnt = ((payload.impact && payload.impact.calls) || []).length;
    const objCnt = (((payload.impact && payload.impact.dtaaras) || []).length + ((payload.impact && payload.impact.srvpgms) || []).length);
    $("btn-impact").disabled = false;
    $("btn-diagram").disabled = false;
    pfState.expandedKeys.clear();
    pfState.level = 0;
    pfState.includeUtil = false;
    $("cnt-impact").textContent = `${crudCnt}+${callCnt}`;
    $("btn-impact").title = `Matriks Dampak: ${crudCnt} File/Tabel CRUD · ${callCnt} External CALL · ${objCnt} DTAARA/SRVPGM`;

    $("btn-toggle-unused").disabled = false;
    $("btn-toggle-decl").disabled = false;
    updateToggleButtons();

    $("btn-exp-clean").disabled = false;
    $("btn-exp-marked").disabled = false;
    $("btn-exp-xlsx").disabled = false;
    $("btn-exp-html").disabled = false;

    rebuildLookups();
    renderOutline();
    renderCodeCanvas();
    renderBreadcrumb("");
    if (state.rightTab === "block") renderInspector("");
    else renderWhereUsed("");

    dsState.resolvedMap.clear();
    syncDsCatalogFromList(payload.ds_catalog || [], true);
  }

  function triggerBlobDownload(text, filename, mime) {
    const blob = new Blob([text], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function downloadExport(kind) {
    if (!state.payload) return;
    const progLbl = (state.payload.meta && state.payload.meta.program) || "RPGSRC";

    if (OFFLINE_MODE) {
      if (kind === "clean") {
        const txt = (state.hideUnused && EMBEDDED_CLEAN_TXT_HIDE) ? EMBEDDED_CLEAN_TXT_HIDE : EMBEDDED_CLEAN_TXT;
        if (txt) {
          const fn = buildClientFilename(progLbl, state.hideUnused ? "clean_no_unused" : "clean", "txt");
          triggerBlobDownload(txt, fn, "text/plain;charset=utf-8");
          showToast(`Mengunduh ${fn}`);
        }
      } else if (kind === "marked" && EMBEDDED_MARKED_TXT) {
        const fn = buildClientFilename(progLbl, "marked", "txt");
        triggerBlobDownload(EMBEDDED_MARKED_TXT, fn, "text/plain;charset=utf-8");
        showToast(`Mengunduh ${fn}`);
      }
      return;
    }

    try {
      if (state.activeSyncPromise) {
        try { await state.activeSyncPromise; } catch (_) {}
      }
      const qs = (kind === "clean" && state.hideUnused) ? "?hide_unused=1" : "";
      const r = await apiFetch(`/api/export/${kind}${qs}`);
      if (!r.ok) {
        if (r.status === 403 || r.status === 401) {
          showToast("Sesi berakhir (idle timeout). Silakan muat ulang halaman (F5) dan login kembali.");
          return;
        }
        showToast("Export gagal: data analisis tidak tersedia.");
        return;
      }
      const blob = await r.res.blob();
      const disp = r.res.headers.get("content-disposition") || "";
      const m = disp.match(/filename="([^"]+)"/);
      const fallbackExt = kind === "html" ? "html" : (kind === "impact.xlsx" ? "xlsx" : "txt");
      const fname = m ? m[1] : buildClientFilename(progLbl, kind.replace(/\.xlsx$/, ""), fallbackExt);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(`Berhasil mengunduh ${fname}`);
    } catch (err) {
      showToast(`Gagal mengunduh: ${err}`);
    }
  }

  function updateConnUI(info) {
    const pill = $("conn-pill");
    const txt = $("conn-text");
    state.connected = !!(info && info.connected);
    pill.classList.toggle("online", state.connected);
    if (state.connected) {
      txt.textContent = `${info.host} (${info.user})`;
      pill.title = `Terhubung ke ${info.host} sebagai ${info.user}`;
      $("btn-login-open").style.display = "none";
      $("btn-logout").style.display = "";
      $("btn-ds-spec").disabled = false;
      // v8.0 Fitur 1: Default Library Blank (tidak auto-isi *LIBL), sediakan tombol chip opsional Job *LIBL
      state.jobLibl = Array.isArray(info.libl) ? info.libl : [];
      const btnJob = $("btn-preset-job");
      if (btnJob) {
        btnJob.style.display = state.jobLibl.length ? "" : "none";
        btnJob.title = state.jobLibl.length ? `Isi dari Job *LIBL: ${state.jobLibl.join(", ")}` : "";
      }
    } else {
      state.jobLibl = [];
      if ($("btn-preset-job")) $("btn-preset-job").style.display = "none";
      $("btn-ds-spec").disabled = dsState.catalog.length === 0;
      txt.textContent = "Belum terhubung";
      pill.title = "Belum terhubung ke AS/400";
      $("btn-login-open").style.display = "";
      $("btn-logout").style.display = "none";
    }
  }

  function handleSessionExpired(errMsg) {
    updateConnUI({ connected: false });
    $("login-err").textContent = errMsg || "Sesi Anda telah berakhir. Muat ulang halaman (F5) untuk membuat sesi baru.";
    $("login-modal").classList.add("open");
  }

  async function initOnlineSession() {
    if (!IS_LOCAL_HOST) {
      for (const el of document.querySelectorAll(".local-only")) {
        el.classList.add("remote-hidden");
      }
    }
    try {
      const r = await apiFetch("/api/drivers");
      if (r.ok && r.data) {
        const d = r.data;
        if (!d.has_pyodbc) {
          $("driver-info").innerHTML = `<span style="color:var(--danger)">Modul <strong>pyodbc</strong> belum terpasang di server (pip install pyodbc).</span>`;
        } else if (d.drivers && d.drivers.length) {
          $("driver-info").innerHTML = `Driver ODBC Server (${d.arch}-bit): <strong>${escHtml(d.drivers[0])}</strong>`;
        } else {
          $("driver-info").innerHTML = `Driver IBM i ODBC tidak terdeteksi di registry server (akan mencoba fallback otomatis).`;
        }
        updateConnUI(d.connection);
        if (!d.connection || !d.connection.connected) {
          $("login-modal").classList.add("open");
          setTimeout(() => $("login-host").focus(), 50);
        }
      }
    } catch (e) {
      showToast("Gagal menghubungi server.");
    }
  }

  const THEME_STORAGE_KEY = "rpgflow_ui_theme_v1";
  try {
    const savedTheme = localStorage.getItem(THEME_STORAGE_KEY);
    if (savedTheme === "light" || savedTheme === "dark") {
      document.documentElement.setAttribute("data-theme", savedTheme);
      $("btn-theme").textContent = savedTheme === "light" ? "🌙" : "☀";
    }
  } catch (_) {}

  $("btn-theme").onclick = () => {
    const html = document.documentElement;
    const isDark = html.getAttribute("data-theme") === "dark";
    const nextTheme = isDark ? "light" : "dark";
    html.setAttribute("data-theme", nextTheme);
    $("btn-theme").textContent = isDark ? "🌙" : "☀";
    try { localStorage.setItem(THEME_STORAGE_KEY, nextTheme); } catch (_) {}
  };

  $("btn-rail-toggle").onclick = () => {
    state.railCollapsed = !state.railCollapsed;
    applyWorkspacePanels();
    saveLayoutPrefs();
  };
  $("btn-panel-outline").onclick = () => {
    state.showOutline = !state.showOutline;
    applyWorkspacePanels();
    saveLayoutPrefs();
  };
  $("btn-panel-inspector").onclick = () => {
    state.showInspector = !state.showInspector;
    applyWorkspacePanels();
    saveLayoutPrefs();
  };
  $("btn-reset-layout").onclick = resetAllLayout;
  $("btn-font-dec").onclick = () => setCodeFontSize(state.codeFontSize - 1);
  $("btn-font-inc").onclick = () => setCodeFontSize(state.codeFontSize + 1);
  $("btn-font-reset").onclick = () => setCodeFontSize(LAYOUT_DEFAULTS.codeFontSize);

  loadLayoutPrefs();
  initResizableSplitters();

  $("tab-clean").onclick = () => switchTab("clean");
  $("tab-audit").onclick = () => switchTab("audit");
  $("rtab-block").onclick = () => switchRightTab("block");
  $("rtab-wu").onclick = () => switchRightTab("wu");
  $("btn-back").onclick = jumpBack;

  $("btn-toggle-unused").onclick = () => {
    state.hideUnused = !state.hideUnused;
    updateToggleButtons();
    applyVisibilityFilters();
    showToast(state.hideUnused ? "Deklarasi Unused disembunyikan dari layar." : "Deklarasi Unused ditampilkan (redup + warning).");
  };

  $("btn-toggle-decl").onclick = () => {
    state.hideDecl = !state.hideDecl;
    updateToggleButtons();
    applyVisibilityFilters();
    showToast(state.hideDecl ? "Deklarasi H/F/D disembunyikan — fokus pada alur logika." : "Deklarasi H/F/D ditampilkan kembali.");
  };

  $("btn-exit-focus").onclick = () => setFocusBlock("");

  $("btn-impact").onclick = () => {
    if (!state.payload) return;
    renderImpactModal();
    $("impact-modal").classList.add("open");
  };
  $("btn-impact-close").onclick = () => $("impact-modal").classList.remove("open");
  $("btn-impact-xlsx").onclick = () => downloadExport("impact.xlsx");
  $("itab-crud").onclick = () => { state.impactTab = "crud"; renderImpactModal(); };
  $("itab-calls").onclick = () => { state.impactTab = "calls"; renderImpactModal(); };
  $("itab-objs").onclick = () => { state.impactTab = "objs"; renderImpactModal(); };

  $("btn-toggle-audit-tag").onclick = () => {
    state.hideAuditBanners = !state.hideAuditBanners;
    applyAuditBannerVisibility();
  };

  $("btn-diagram").onclick = () => {
    if (!state.payload) return;
    populateDiagramTargets();
    $("diagram-modal").classList.add("open");
    refreshDiagramPreview();
  };
  $("btn-diag-close").onclick = () => $("diagram-modal").classList.remove("open");
  $("btn-diag-close-top").onclick = () => $("diagram-modal").classList.remove("open");
  $("dtab-process").onclick = () => { diagState.mode = "process"; refreshDiagramPreview(); };
  $("dtab-callgraph").onclick = () => { diagState.mode = "callgraph"; refreshDiagramPreview(); };
  $("dtab-flowchart").onclick = () => { diagState.mode = "flowchart"; refreshDiagramPreview(); };
  $("sel-diag-target").addEventListener("change", () => {
    diagState.blockId = $("sel-diag-target").value || "";
    refreshDiagramPreview();
  });
  $("btn-diag-copy").onclick = copyActiveDiagramMermaid;
  if ($("btn-diag-process")) $("btn-diag-process").onclick = () => downloadDiagramFile("process.txt");
  $("btn-diag-drawio").onclick = () => downloadDiagramFile("drawio");

  $("pftab-spine").onclick = () => { pfState.compact = false; applyPfExpandLevel(pfState.level); };
  $("pftab-compact").onclick = () => { pfState.compact = true; applyPfExpandLevel(pfState.level); };
  $("btn-pf-lvl-dec").onclick = () => applyPfExpandLevel(pfState.level - 1);
  $("btn-pf-lvl-inc").onclick = () => applyPfExpandLevel(pfState.level + 1);
  $("sel-pf-level").addEventListener("change", () => {
    applyPfExpandLevel(Number($("sel-pf-level").value || 0));
  });
  $("btn-pf-expand-all").onclick = () => {
    const pf = state.payload && state.payload.process_flow;
    if (!pf) return;
    const maxD = computePfMaxDepth(pf, pfState.includeUtil);
    applyPfExpandLevel(maxD);
  };
  $("btn-pf-collapse-all").onclick = () => applyPfExpandLevel(0);
  $("chk-pf-inc-util").addEventListener("change", () => {
    pfState.includeUtil = !!$("chk-pf-inc-util").checked;
    applyPfExpandLevel(pfState.level);
  });
  $("pf-body").addEventListener("click", (ev) => {
    const tog = ev.target.closest("[data-pf-toggle]");
    if (tog) {
      const k = tog.dataset.pfToggle;
      if (pfState.expandedKeys.has(k)) pfState.expandedKeys.delete(k);
      else pfState.expandedKeys.add(k);
      renderProcessFlowModal();
      return;
    }
    const fbtn = ev.target.closest("[data-pf-focus-bid]");
    if (fbtn) {
      $("diagram-modal").classList.remove("open");
      setFocusBlock(fbtn.dataset.pfFocusBid);
      return;
    }
    const seqEl = ev.target.closest("[data-pf-idx]");
    if (seqEl) {
      const idx = Number(seqEl.dataset.pfIdx);
      $("diagram-modal").classList.remove("open");
      if (state.tab !== "clean") switchTab("clean");
      ensureLineVisible(idx);
      const l = state.payload && state.payload.lines[idx];
      highlightBlock(l ? (l.block_id || l.owner_block_id || "") : "", idx, true);
    }
  });

  /* ==============================================================
     MINI-APP MODAL RELASI OBJEK MANDIRI (SHARED CACHE LAN & FULL IMPACT)
     ============================================================== */
  const relState = {
    tab: "callee",
    cachedLibs: [],
    libStatus: [],
    totalRel: 0,
    lastResult: null,
    lastLibs: [],
    missingLibs: [],
    autoReanalyze: false,
    syncState: null,
    validateReport: null,
    validating: false,
    pollTimer: null,
    pollErrCount: 0,
    treeDepth: 3,
    treeDir: "downstream",
    treeResult: null,
    treeLoading: false,
    treeError: "",
    lfKeysLoading: false,
  };

  async function refreshRelLibsInfo() {
    if (OFFLINE_MODE) return;
    try {
      const r = await apiFetch("/api/rel/libs");
      if (r.ok && r.data && r.data.ok) {
        relState.cachedLibs = r.data.libs || [];
        relState.libStatus = r.data.status || [];
        relState.totalRel = r.data.total_rel || 0;
        $("cnt-rel-libs").textContent = String(relState.cachedLibs.length);
        $("rel-cache-badge").textContent = `SQLite Cache: ${relState.cachedLibs.length} lib · ${relState.totalRel} relasi`;
      }
    } catch (_) {}
  }

  function renderRelModalBody() {
    const res = relState.lastResult;
    const lfDetails = (res && res.lf_details) || [];
    const btnLfTab = $("reltab-lfkeys");
    if (btnLfTab) {
      if (lfDetails.length > 0) {
        btnLfTab.style.display = "inline-flex";
        btnLfTab.textContent = `🗝 LF Relasi (${lfDetails.length})`;
      } else {
        btnLfTab.style.display = "none";
        if (relState.tab === "lfkeys") relState.tab = "callee";
      }
      btnLfTab.classList.toggle("active", relState.tab === "lfkeys");
    }

    $("reltab-callee").classList.toggle("active", relState.tab === "callee");
    $("reltab-caller").classList.toggle("active", relState.tab === "caller");
    $("reltab-var").classList.toggle("active", relState.tab === "var");
    $("reltab-tree").classList.toggle("active", relState.tab === "tree");
    $("reltab-sync").classList.toggle("active", relState.tab === "sync");
    const totalCallee = res ? (res.data || []).reduce((a, d) => a + (d.callees || []).length, 0) : 0;
    const totalCaller = res ? (res.data || []).reduce((a, d) => a + (d.callers || []).length, 0) : 0;
    const totalVar = res ? (res.data || []).reduce((a, d) => a + (d.var_entries || []).length, 0) : 0;

    $("reltab-callee").textContent = `⬇ Callee / Downstream (${totalCallee})`;
    $("reltab-caller").textContent = `⬆ Caller / Where-Used (${totalCaller})`;
    $("reltab-var").textContent = `⚡ Trace *VARIABLE (${totalVar})`;

    const hasRes = !!(res && (res.data || []).length);
    $("btn-rel-exp-xlsx").disabled = !hasRes;
    $("btn-rel-exp-csv").disabled = !hasRes;
    $("btn-rel-exp-txt").disabled = !hasRes;

    const body = $("rel-body");


    if (relState.tab === "lfkeys") {
      if (!lfDetails.length) {
        body.innerHTML = `<div style="color:var(--text-dim);padding:24px;text-align:center;">Tidak ada data Logical File (LF) / Key untuk target ini.</div>`;
        return;
      }
      const rootPf = lfDetails[0] ? `${lfDetails[0].pf_lib.padEnd(10, " ")} / ${lfDetails[0].pf_name}` : "";
      let blocksHtml = "";
      lfDetails.forEach((it, idx) => {
        const uBadge = it.unique
          ? `<span class="pill pill-warn" style="margin-left:6px;">UNIQUE</span>`
          : "";
        const tgtBadge = it.is_target ? ` <span class="pill pill-aktif">TARGET</span>` : "";
        const lfRef = `${it.lf_lib}/${it.lf_name}`;
        let keyLines = `<div style="color:var(--text-dim);padding-left:20px;">- (Tanpa Key / Non-Keyed)</div>`;
        if (it.keys && it.keys.length) {
          keyLines = it.keys.map((k) => {
            const ordFull = k.order === "DESC" ? "Descending" : "Ascending";
            const typ = k.dtype ? ` · ${escHtml(k.dtype)}${k.len ? "(" + escHtml(k.len) + ")" : ""}` : "";
            const kdesc = k.text ? ` — ${escHtml(k.text)}` : "";
            return `<div style="padding-left:20px;line-height:1.5;">- <strong>${escHtml(k.field.padEnd(10, " "))}</strong> <span style="color:var(--text-muted);">(${ordFull}, Pos: ${k.seq}${typ})</span>${kdesc ? `<span style="color:var(--text-dim);">${kdesc}</span>` : ""}</div>`;
          }).join("");
        }
        let selHtml = "";
        if (it.select_omit && it.select_omit.length) {
          const selLines = it.select_omit.map((so) => {
            const rl = escHtml((so.rule || "").padEnd(6, " "));
            const fl = escHtml((so.field || "").padEnd(10, " "));
            const cm = escHtml(so.comp || "");
            const vl = so.value ? ` ${escHtml(so.value)}` : "";
            return `<div style="padding-left:20px;line-height:1.5;color:#fde68a;">- ${rl} ${fl} ${cm}${vl}</div>`;
          }).join("");
          selHtml = `<div style="margin-top:4px;padding-left:16px;color:var(--warn);">[+] Select / Omit :</div>${selLines}`;
        }
        blocksHtml += `<div style="padding:10px 14px;border-bottom:1px dashed var(--border);font-family:var(--font-code);font-size:12px;">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <strong>${String(idx + 1).padStart(3, " ")}. LF: ${escHtml(it.lf_lib.padEnd(10, " "))} / ${escHtml(it.lf_name.padEnd(10, " "))}</strong>
            ${uBadge}${tgtBadge}
            <span style="color:var(--text-muted);font-family:var(--font-ui);font-size:11.5px;">${escHtml(it.desc || "")}</span>
            <button type="button" class="nav-mini-btn" data-rel-focus-obj="${escHtml(lfRef)}" title="Analisis relasi ${escHtml(lfRef)}">🔍</button>
          </div>
          <div style="margin-top:4px;padding-left:16px;color:var(--accent);">[+] Key Field(s)  :</div>
          ${keyLines}
          ${selHtml}
        </div>`;
      });
      body.innerHTML = `<div class="ds-spec-card">
        <div class="ds-spec-card-hdr" style="flex-wrap:wrap;gap:8px;">
          <span class="ds-spec-card-title">🗝 LF RELASI — ${escHtml(rootPf)} (${lfDetails.length} LF)</span>
          <span style="display:inline-flex;align-items:center;gap:8px;">
            <span class="ds-spec-card-meta">${relState.lfKeysLoading ? "⏳ Mengambil Key Field(s) & Select/Omit dari AS/400…" : (state.connected ? "Key & Select/Omit: DSPFD *ACCPTH + *SELECT" : "Mode Offline (Cache)")}</span>
            <button type="button" id="btn-rel-copy-lfreport" class="btn btn-sm">📋 Salin Report Teks</button>
          </span>
        </div>
        ${relState.lfKeysLoading ? `<div style="padding:8px 14px;font-size:11.5px;color:var(--accent);border-bottom:1px solid var(--border);">⏳ Memuat Key Field(s) &amp; Select/Omit untuk ${lfDetails.filter(x => !x.keys_loaded).length} LF…</div>` : ""}
        <div>${blocksHtml}</div>
      </div>`;
      const copyBtn = $("btn-rel-copy-lfreport");
      if (copyBtn) {
        copyBtn.onclick = () => {
          const outLines = [
            "=".repeat(70),
            ` MENGANALISIS RELASI PF: ${rootPf}`,
            "=".repeat(70),
            `[✔] Ditemukan ${lfDetails.length} Logical File (LF).`,
            ""
          ];
          lfDetails.forEach((it, idx) => {
            outLines.push(`   ${String(idx + 1).padStart(2, " ")}. LF: ${it.lf_lib.padEnd(10, " ")} / ${it.lf_name.padEnd(10, " ")}`);
            outLines.push("        [+] Key Field(s)  :");
            if (it.keys && it.keys.length) {
              it.keys.forEach((k) => {
                const ordFull = k.order === "DESC" ? "Descending" : "Ascending";
                outLines.push(`            - ${k.field.padEnd(10, " ")} (${ordFull.padEnd(10, " ")}, Pos: ${k.seq})`);
              });
            } else {
              outLines.push("            - (Tanpa Key / Non-Keyed)");
            }
            if (it.select_omit && it.select_omit.length) {
              outLines.push("        [+] Select / Omit :");
              it.select_omit.forEach((so) => {
                outLines.push(`            - ${(so.rule || "").padEnd(6, " ")} ${(so.field || "").padEnd(10, " ")} ${so.comp || ""}${so.value ? " " + so.value : ""}`.trimEnd());
              });
            }
            outLines.push("-".repeat(70));
          });
          copyTextSafe(outLines.join("\n"), `Report ${lfDetails.length} LF berhasil disalin.`);
        };
      }
      return;
    }

    if (relState.tab === "tree") {
      const tr = relState.treeResult;
      const depthOpts = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].map(n =>
        `<option value="${n}" ${relState.treeDepth === n ? "selected" : ""}>${n} Level${n === 10 ? " (Maks)" : ""}</option>`
      ).join("");
      const disBuild = relState.treeLoading ? "disabled" : "";
      const ctrlHtml = `
        <div class="ds-spec-card">
          <div class="ds-spec-card-hdr" style="flex-wrap:wrap;gap:6px;">
            <span class="ds-spec-card-title">🌳 Multi-Level Impact Tree (Pelindung Rekursi / Cycle Guard)</span>
            <span style="display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap;">
              <select id="sel-itree-dir" style="background:var(--bg-input);color:var(--text-main);border:1px solid var(--border);border-radius:5px;padding:3px 7px;font-size:11.5px;">
                <option value="downstream" ${relState.treeDir === "downstream" ? "selected" : ""}>⬇ Downstream (Callee / PF→LF)</option>
                <option value="upstream" ${relState.treeDir === "upstream" ? "selected" : ""}>⬆ Upstream (Caller / Where-Used)</option>
              </select>
              <select id="sel-itree-depth" style="background:var(--bg-input);color:var(--text-main);border:1px solid var(--border);border-radius:5px;padding:3px 7px;font-size:11.5px;">${depthOpts}</select>
              <button type="button" class="btn btn-sm btn-primary" data-itree-build="1" ${disBuild}>${relState.treeLoading ? "⏳ Membangun…" : "🌳 Bangun Tree"}</button>
            </span>
          </div>
          <div style="padding:8px 12px;font-size:11.5px;color:var(--text-muted);">
            ${relState.treeLoading
              ? "⏳ Membangun pohon dampak &amp; tabel relasi dari Shared SQLite Cache…"
              : (relState.treeError
                  ? `<span style="color:var(--danger);">⚠ ${escHtml(relState.treeError)}</span>`
                  : (tr
                      ? `Arah: <strong>${escHtml(tr.direction.toUpperCase())}</strong> · Kedalaman Tercapai: <strong>L${tr.max_depth_reached}</strong> (batas ${tr.max_depth_requested}) · Total Node: <strong>${tr.total_nodes}</strong> · Relasi (Edges): <strong>${(tr.edges || []).length}</strong> · Siklus Dicegah: <strong>${tr.cycles_detected}</strong> · ⚡ ${tr.elapsed_ms} ms${tr.truncated ? " · <strong style='color:var(--warn)'>Dipangkas (batas node)</strong>" : ""}`
                      : "Pilih arah &amp; kedalaman (1–10 level) lalu klik <strong>🌳 Bangun Tree</strong>."))}
          </div>
        </div>`;

      function renderTreeNodeHtml(nd, depth) {
        const pad = depth * 18;
        const isVarNd = (nd.name === "*VARIABLE");
        const canRead = (nd.type === "*PGM" || nd.type === "*SRVPGM") && !nd.cycle && !isVarNd;
        const readBtn = canRead
          ? `<button type="button" class="nav-mini-btn" data-rel-read-flow="${escHtml(nd.lib && nd.lib !== "*LIBL" ? nd.lib + "/" + nd.name : nd.name)}" title="Buka source ${escHtml(nd.name)} di Flow Reader">📖</button>`
          : (isVarNd ? `<button type="button" class="nav-mini-btn" data-rel-goto-var="1" title="Buka tab Trace *VARIABLE">⚡ Trace</button>` : "");
        const cycPill = nd.cycle ? `<span class="pill pill-mati">↻ REKURSIF</span>` : "";
        const trcPill = nd.truncated ? `<span class="pill pill-warn">BATAS NODE</span>` : "";
        let h = `<div class="itree-row" style="padding-left:${pad + 10}px;">
          <span style="color:var(--text-dim);">${depth ? "└─" : "●"}</span>
          <span class="pill pill-sys">L${nd.level}</span>
          <span class="pill">${escHtml(nd.type)}</span>
          <strong style="${isVarNd ? "color:var(--warn);" : ""}">${escHtml(nd.lib)}/${escHtml(nd.name)}</strong>
          ${readBtn}
          <span style="color:var(--warn);font-size:11px;">${escHtml(nd.usage)}</span>
          <span style="color:var(--text-muted);font-family:var(--font-ui);font-size:11px;">${escHtml(nd.desc)}</span>
          ${cycPill}${trcPill}
        </div>`;
        for (const ch of (nd.children || [])) h += renderTreeNodeHtml(ch, depth + 1);
        return h;
      }

      let treeHtml = "";
      let tableHtml = "";
      if (tr && (tr.trees || []).length) {
        const edges = tr.edges || [];
        let hintBanner = "";
        if (!edges.length && (tr.other_dir_count || 0) > 0) {
          const oDir = tr.other_dir || (tr.direction === "downstream" ? "upstream" : "downstream");
          const oLbl = oDir === "upstream" ? "⬆ Upstream (Caller / Where-Used)" : "⬇ Downstream (Callee / PF→LF)";
          hintBanner = `<div class="ds-spec-card" style="border-color:var(--accent);">
            <div class="ds-spec-card-hdr" style="flex-wrap:wrap;gap:8px;">
              <span class="ds-spec-card-title">💡 Tidak ada relasi pada arah ${escHtml(tr.direction.toUpperCase())}, namun ditemukan <strong>${tr.other_dir_count}</strong> relasi pada arah ${escHtml(oDir.toUpperCase())}.</span>
              <button type="button" class="btn btn-sm btn-primary" data-itree-switch-dir="${escHtml(oDir)}">Beralih ke ${oLbl}</button>
            </div>
          </div>`;
        }
        treeHtml = `${hintBanner}<div class="ds-spec-card">
          <div class="ds-spec-card-hdr">
            <span class="ds-spec-card-title">🌿 Hierarki Impact Tree (${tr.total_nodes} node)</span>
            <span class="ds-spec-card-meta">Arah: ${escHtml(tr.direction.toUpperCase())} · L0 → L${tr.max_depth_reached}</span>
          </div>
          <div style="padding:6px 0;">${tr.trees.map(t => renderTreeNodeHtml(t, 0)).join("")}</div>
        </div>`;

        let eRows = "";
        if (edges.length) {
          edges.forEach((ed, idxE) => {
            const isVarE = (ed.child_name === "*VARIABLE") || String(ed.child || "").endsWith("/*VARIABLE");
            const canReadE = (ed.type === "*PGM" || ed.type === "*SRVPGM") && !ed.cycle && !isVarE;
            const cRef = (ed.child_lib && ed.child_lib !== "*LIBL") ? `${ed.child_lib}/${ed.child_name}` : (ed.child_name || ed.child);
            const rBtn = canReadE
              ? `<button type="button" class="nav-mini-btn" data-rel-read-flow="${escHtml(cRef)}" title="Buka source di Flow Reader">📖</button>`
              : (isVarE ? `<button type="button" class="nav-mini-btn" data-rel-goto-var="1">⚡</button>` : "");
            const stBadge = ed.cycle
              ? `<span class="pill pill-mati">↻ REKURSIF</span>`
              : (isVarE ? `<span class="pill pill-warn">*VARIABLE</span>` : `<span class="pill pill-aktif">OK</span>`);
            eRows += `<tr>
              <td>${idxE + 1}</td>
              <td><span class="pill pill-sys">L${ed.level}</span></td>
              <td><code>${escHtml(ed.parent)}</code></td>
              <td><strong><code>${escHtml(ed.child)}</code></strong> ${rBtn}</td>
              <td><code>${escHtml(ed.type)}</code></td>
              <td>${escHtml(ed.usage)}</td>
              <td style="color:var(--text-muted);">${escHtml(ed.desc)}</td>
              <td>${stBadge}</td>
            </tr>`;
          });
        } else {
          const emptyMsg = (relState.missingLibs && relState.missingLibs.length)
            ? `Belum ada data relasi karena library (${escHtml(relState.missingLibs.join(", "))}) belum di-sync ke SQLite Cache.`
            : `Tidak ditemukan cabang relasi pada arah ${escHtml(tr.direction.toUpperCase())} untuk target ini.`;
          eRows = `<tr><td colspan="8" style="color:var(--text-dim);text-align:center;">${emptyMsg}</td></tr>`;
        }
        tableHtml = `<div class="ds-spec-card">
          <div class="ds-spec-card-hdr">
            <span class="ds-spec-card-title">📋 Tabel Detail Impact Tree (${edges.length} baris relasi)</span>
            <span class="ds-spec-card-meta">Semua hop L1–L${tr.max_depth_reached}</span>
          </div>
          <table class="crud-table" style="margin:0;">
            <thead><tr><th>No</th><th>Level</th><th>Parent (Asal)</th><th>Child (Terdampak)</th><th>Type</th><th>Usage / Relasi</th><th>Description</th><th>Status</th></tr></thead>
            <tbody>${eRows}</tbody>
          </table>
        </div>`;
      } else if (!relState.treeLoading) {
        treeHtml = `<div style="color:var(--text-dim);padding:24px;text-align:center;">Masukkan Target Objek/File di atas lalu klik <strong>🌳 Bangun Tree</strong> untuk melihat Hierarki &amp; Tabel Detail Impact Tree hingga 10 level.</div>`;
      }
      body.innerHTML = ctrlHtml + treeHtml + tableHtml;
      return;
    }

    if (relState.tab === "sync") {
      const st = relState.syncState || { running: false, percent: 0, stage: "Siap", logs: [], user: "", error: "" };
      let tblRows = "";
      if (relState.libStatus.length) {
        for (const item of relState.libStatus) {
          const ok = (b) => b ? `<span class="pill pill-aktif">OK</span>` : `<span class="pill pill-mati">—</span>`;
          const stCnt = item.stamp_count ? `${item.stamp_count} obj` : `<span style="color:var(--text-dim);">Belum</span>`;
          const lastSync = item.last_sync_at ? `${escHtml(item.last_sync_at)}${item.last_sync_mode ? " (" + escHtml(item.last_sync_mode) + ")" : ""}` : "—";
          tblRows += `<tr>
            <td><strong>${escHtml(item.lib)}</strong></td>
            <td>${ok(item.has_rel)}</td>
            <td>${ok(item.has_desc)}</td>
            <td>${ok(item.has_dbr)}</td>
            <td>${stCnt}</td>
            <td>${item.var_done}/${item.var_total} PGM</td>
            <td style="color:var(--text-muted);font-size:11px;">${lastSync}</td>
          </tr>`;
        }
      } else {
        tblRows = `<tr><td colspan="7" style="color:var(--text-dim);text-align:center;">Belum ada library di Shared SQLite Cache server. Isi kolom Scope (*LIBL) di atas lalu klik tombol Cek Validasi / Sync Delta di bawah.</td></tr>`;
      }

      const disSync = (!state.connected || st.running || relState.validating) ? "disabled" : "";
      const connHint = state.connected
        ? `Terhubung sebagai <strong>${escHtml($("conn-text").textContent)}</strong> — seluruh klien LAN berbagi <code>cache\\relasi_cache.db</code> (ACID SQLite).`
        : `<span style="color:var(--warn);">Login AS/400 diperlukan untuk Cek Validasi / Sync (pencarian lokal dari SQLite cache tetap bisa dipakai mandiri kapan saja).</span>`;

      let valCardHtml = "";
      if (relState.validateReport) {
        const vr = relState.validateReport;
        const vRows = (vr.libraries || []).map(v => {
          const stPill = v.status === "SYNCED"
            ? `<span class="pill pill-aktif">✔ SINKRON</span>`
            : (v.status === "NOT_CACHED"
                ? `<span class="pill pill-mati">BELUM SYNC</span>`
                : `<span class="pill pill-warn">${escHtml(v.status_label)}</span>`);
          const authBadge = v.authority_warning
            ? `<div style="color:var(--warn);font-size:10.5px;margin-top:2px;">⚠ Potensi beda otoritas (${v.missing_count} objek tidak terlihat — Upsert aman, tidak menghapus cache lama)</div>`
            : (v.missing_count > 0 ? `<div style="color:var(--text-dim);font-size:10.5px;">${v.missing_count} objek cache tidak terlihat di AS/400</div>` : "");
          const samples = (v.sample_changes || []).length
            ? `<div style="font-family:var(--font-code);font-size:10.5px;color:var(--text-muted);margin-top:2px;">${escHtml(v.sample_changes.join(", "))}</div>`
            : "";
          return `<tr>
            <td><strong>${escHtml(v.lib)}</strong></td>
            <td>${stPill}${authBadge}${samples}</td>
            <td>${v.same_count}</td>
            <td>+${v.new_pgms} / ~${v.changed_pgms}</td>
            <td>+${v.new_files} / ~${v.changed_files}</td>
            <td>${v.desc_only}</td>
          </tr>`;
        }).join("");
        const deltaBtn = vr.any_changes
          ? `<button type="button" class="btn btn-sm btn-primary" data-rel-sync="delta" ${disSync}>⚡ Sync Delta Sekarang (${vr.total_delta_pgms} PGM · ${vr.total_delta_files} FILE)</button>`
          : `<span class="pill pill-aktif">✔ Semua Library Sudah 100% Sinkron</span>`;
        valCardHtml = `
          <div class="ds-spec-card" style="border-color:${vr.any_changes ? "var(--warn)" : "var(--success)"};">
            <div class="ds-spec-card-hdr" style="flex-wrap:wrap;gap:8px;">
              <span class="ds-spec-card-title">🔍 Hasil Validasi vs Master AS/400 (${escHtml(vr.checked_at)} · ⚡ ${vr.elapsed_ms} ms)</span>
              <span>${deltaBtn}</span>
            </div>
            <table class="crud-table" style="margin:0;">
              <thead><tr><th>Library</th><th>Status Validasi</th><th>Sama</th><th>PGM Baru/Ubah</th><th>FILE Baru/Ubah</th><th>Desc Saja</th></tr></thead>
              <tbody>${vRows}</tbody>
            </table>
          </div>`;
      }

      body.innerHTML = `
        <div class="ds-spec-card">
          <div class="ds-spec-card-hdr" style="flex-wrap:wrap;gap:6px;">
            <span class="ds-spec-card-title">⚙ Shared SQLite Cache AS/400 (cache\\relasi_cache.db · ACID · Upsert-Only)</span>
            <span class="ds-spec-card-meta">${connHint}</span>
          </div>
          <div style="padding:12px;">
            <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
              <button type="button" class="btn btn-sm btn-primary" data-rel-validate="1" ${disSync}>${relState.validating ? "⏳ Memvalidasi…" : "🔍 Cek Validasi vs AS/400"}</button>
              <button type="button" class="btn btn-sm" data-rel-sync="delta" ${disSync} title="Tarik HANYA program/file baru atau berubah (0 auto-delete · aman untuk beda otoritas LAN)">⚡ Sync Delta (Upsert Aman)</button>
              <button type="button" class="btn btn-sm" data-rel-sync="full" ${disSync} title="Scan ulang seluruh library dan bersihkan objek yang benar-benar sudah dihapus di AS/400">🔄 Re-Sync Penuh &amp; Prune</button>
              <button type="button" class="btn btn-sm" data-rel-sync="batch_var" ${disSync}>🔍 Batch Trace *VARIABLE</button>
              <span style="margin-left:auto;font-size:11.5px;color:var(--accent);font-family:var(--font-code);">${escHtml(st.running ? `Berjalan (${st.percent}% · ${st.user}): ${st.stage}` : (st.error ? `Error: ${st.error}` : `Status: ${st.stage || "Siap"}`))}</span>
            </div>
            <div class="rel-prog-wrap"><div class="rel-prog-fill" style="width:${st.percent || 0}%;"></div></div>
            <div class="rel-log-box">${escHtml((st.logs || []).join("\n") || "(Log sinkronisasi real-time akan tampil di sini…)")}</div>
          </div>
        </div>
        ${valCardHtml}
        <div class="ds-spec-card">
          <div class="ds-spec-card-hdr">
            <span class="ds-spec-card-title">📚 Status Library pada Shared SQLite Cache Server (${relState.libStatus.length})</span>
            <span class="ds-spec-card-meta">Total ${relState.totalRel} relasi siap pakai (&lt;5 ms)</span>
          </div>
          <table class="crud-table" style="margin:0;">
            <thead><tr><th>Library</th><th>Relasi</th><th>Deskripsi</th><th>PF → LF</th><th>Objek Stamp</th><th>*VARIABLE</th><th>Terakhir Sync</th></tr></thead>
            <tbody>${tblRows}</tbody>
          </table>
        </div>`;
      return;
    }

    if (!hasRes) {
      body.innerHTML = `<div style="color:var(--text-dim);padding:24px;text-align:center;">Mode Mandiri: Masukkan Scope Library &amp; Target Objek/File (bisa multi dipisah koma) lalu klik <strong>🔍 Analisis Lokal</strong> tanpa perlu membaca source program dulu, atau buka tab <strong>⚙ Status &amp; Sync Cache</strong> untuk sinkronisasi library baru.</div>`;
      return;
    }

    let html = "";
    if (relState.missingLibs && relState.missingLibs.length) {
      const missStr = relState.missingLibs.join(", ");
      const actionBtn = state.connected
        ? `<button type="button" class="btn btn-sm btn-primary" data-rel-sync-missing="1">⚡ Sync Library Ini Sekarang &amp; Tampilkan Relasi</button>`
        : `<button type="button" class="btn btn-sm btn-primary" data-rel-open-login="1">🔑 Login AS/400 untuk Sync</button>`;
      html += `<div class="ds-spec-card" style="border-color:var(--warn);">
        <div class="ds-spec-card-hdr" style="background:rgba(245, 158, 11, 0.12);flex-wrap:wrap;gap:8px;">
          <span class="ds-spec-card-title" style="color:var(--warn);white-space:normal;word-break:break-word;">⚠ Library Belum Lengkap di Shared Cache Server: ${escHtml(missStr)}</span>
          <span style="flex-shrink:0;">${actionBtn}</span>
        </div>
        <div style="padding:8px 12px;font-size:11.5px;color:var(--text-muted);line-height:1.45;white-space:normal;">
          Data <strong>Caller / Where-Used (termasuk CL/CLLE, COBOL, SRVPGM)</strong> dan relasi <strong>PF → LF</strong> disimpan ke <code>cache\\relasi_cache.db</code> (SQLite ACID bersama server LAN). Klik <strong>⚡ Sync Library Ini Sekarang</strong> (atau centang <strong>Auto-Sync</strong>) untuk sinkronisasi Delta Upsert sekali saja.
        </div>
      </div>`;
    }
    for (const item of res.data) {
      const targetLbl = `${item.target_lib}/${item.target_name}`;
      const fbBadge = item.from_session_fallback
        ? `<span class="pill pill-warn" style="margin-left:6px;" title="Data sementara diambil dari hasil Baca Source sesi ini karena library belum di-sync ke cache server">Sesi Baca Source (Belum Sync Cache)</span>`
        : "";
      const lfBadges = (item.lf_pairs || []).length
        ? `<div style="padding:6px 12px;font-size:11px;border-bottom:1px solid var(--border);color:var(--accent);">Turunan LF (DSPDBR): ${(item.lf_pairs || []).map(l => `<code>${escHtml(l.lib)}/${escHtml(l.file)}</code>`).join(", ")}</div>`
        : "";

      if (relState.tab === "callee") {
        let rowsH = "";
        if ((item.callees || []).length) {
          item.callees.forEach((c, i) => {
            const isVarRow = (c.obj_name === "*VARIABLE");
            const readBtn = (c.type === "*PGM" && !isVarRow)
              ? `<button type="button" class="nav-mini-btn" data-rel-read-flow="${escHtml(c.tgt_lib && c.tgt_lib !== "*LIBL" ? c.tgt_lib + "/" + c.obj_name : c.obj_name)}" title="Buka source ${escHtml(c.obj_name)} di Flow Reader (dengan riwayat kembali)">📖</button>`
              : (isVarRow
                  ? `<button type="button" class="nav-mini-btn" data-rel-goto-var="1" title="Buka tab ⚡ Trace *VARIABLE untuk lacak program yang dipanggil variabel ini">⚡ Trace</button>` +
                    (c.var_name ? ` <span class="pill pill-warn">${escHtml(c.var_name)}</span>` : "")
                  : "");
            rowsH += `<tr>
              <td>${i + 1}</td>
              <td><code>${escHtml(c.type)}</code></td>
              <td><code>${escHtml(c.tgt_lib)}</code></td>
              <td><strong style="${isVarRow ? "color:var(--warn);" : ""}"><code>${escHtml(c.obj_name)}</code></strong> ${readBtn}</td>
              <td>${escHtml(c.usage)}</td>
              <td style="color:var(--text-muted);">${escHtml(c.desc)}</td>
            </tr>`;
          });
        } else {
          rowsH = `<tr><td colspan="6" style="color:var(--text-dim);text-align:center;">(Tidak ada objek yang dipanggil)</td></tr>`;
        }
        html += `<div class="ds-spec-card">
          <div class="ds-spec-card-hdr">
            <span class="ds-spec-card-title">⬇ ${escHtml(targetLbl)} ${item.desc ? "— " + escHtml(item.desc) : ""}${fbBadge}</span>
            <span class="ds-spec-card-meta">${(item.callees || []).length} objek dipanggil</span>
          </div>
          ${lfBadges}
          <table class="crud-table" style="margin:0;">
            <thead><tr><th>No</th><th>Type</th><th>Tgt Lib</th><th>Object Name</th><th>Usage / Details</th><th>Description</th></tr></thead>
            <tbody>${rowsH}</tbody>
          </table>
        </div>`;
      } else if (relState.tab === "caller") {
        let rowsH = "";
        if ((item.callers || []).length) {
          item.callers.forEach((cl, i) => {
            const readBtn = `<button type="button" class="nav-mini-btn" data-rel-read-flow="${escHtml(cl.src_lib + "/" + cl.src_pgm)}" title="Buka alur kode ${escHtml(cl.src_pgm)} di Flow Reader">📖</button>`;
            rowsH += `<tr>
              <td>${i + 1}</td>
              <td><code>${escHtml(cl.src_lib)}</code></td>
              <td><strong><code>${escHtml(cl.src_pgm)}</code></strong> ${readBtn}</td>
              <td><code>${escHtml(cl.ref_lib)}</code></td>
              <td>${escHtml(cl.role)}</td>
              <td style="color:var(--text-muted);">${escHtml(cl.desc)}</td>
            </tr>`;
          });
        } else {
          rowsH = `<tr><td colspan="6" style="color:var(--text-dim);text-align:center;">(Tidak ada program pemanggil tercatat pada scope ini)</td></tr>`;
        }
        html += `<div class="ds-spec-card">
          <div class="ds-spec-card-hdr">
            <span class="ds-spec-card-title">⬆ Pemanggil ${escHtml(targetLbl)} ${item.desc ? "— " + escHtml(item.desc) : ""}</span>
            <span class="ds-spec-card-meta">${(item.callers || []).length} pemanggil</span>
          </div>
          ${lfBadges}
          <table class="crud-table" style="margin:0;">
            <thead><tr><th>No</th><th>Caller Lib</th><th>Caller PGM</th><th>Ref Lib</th><th>Role / Details</th><th>Description</th></tr></thead>
            <tbody>${rowsH}</tbody>
          </table>
        </div>`;
      } else if (relState.tab === "var") {
        const traceBtn = state.connected
          ? `<button type="button" class="btn btn-sm btn-primary" data-rel-trace-lib="${escHtml(item.target_lib)}" data-rel-trace-pgm="${escHtml(item.target_name)}">${(item.var_entries || []).length ? "🔄 Re-Trace *VARIABLE" : "⚡ Trace *VARIABLE Sekarang"}</button>`
          : `<button type="button" class="btn btn-sm" data-rel-open-login="1">🔑 Login untuk Trace</button>`;
        let rowsH = "";
        if ((item.var_entries || []).length) {
          item.var_entries.forEach((v, i) => {
            rowsH += `<tr>
              <td>${i + 1}</td>
              <td><code>${escHtml(v.src_location)}</code></td>
              <td><code>${escHtml(v.var_name || "-")}</code></td>
              <td><strong><code>${escHtml(v.resolved_obj || "-")}</code></strong></td>
              <td><span class="pill ${v.resolution_type === "RESOLVED_LITERAL" ? "pill-aktif" : "pill-warn"}">${escHtml(v.resolution_type)}</span></td>
              <td style="font-family:var(--font-code);font-size:11px;">${escHtml(v.evidence_line)}</td>
            </tr>`;
          });
        } else {
          rowsH = `<tr><td colspan="6" style="color:var(--text-dim);text-align:center;">${item.has_var_call ? "Program ini memanggil *VARIABLE tetapi belum di-trace ke cache lokal." : "Program ini tidak memiliki panggilan *VARIABLE."}</td></tr>`;
        }
        html += `<div class="ds-spec-card">
          <div class="ds-spec-card-hdr">
            <span class="ds-spec-card-title">⚡ Trace *VARIABLE — ${escHtml(targetLbl)}</span>
            <span>${traceBtn}</span>
          </div>
          <table class="crud-table" style="margin:0;">
            <thead><tr><th>No</th><th>Source Location</th><th>Var</th><th>Resolved</th><th>Status</th><th>Evidence Line</th></tr></thead>
            <tbody>${rowsH}</tbody>
          </table>
        </div>`;
      }
    }
    body.innerHTML = html;
  }

  function stopRelSyncPolling() {
    if (relState.pollTimer) {
      clearTimeout(relState.pollTimer);
      relState.pollTimer = null;
    }
    relState.pollErrCount = 0;
  }

  function startRelSyncPolling() {
    if (relState.pollTimer) return;
    relState.pollErrCount = 0;
    const pollTick = async () => {
      relState.pollTimer = null;
      try {
        const r = await apiFetch("/api/rel/sync-status");
        if (r.status === 401 || r.status === 403) {
          stopRelSyncPolling();
          return;
        }
        if (r.ok && r.data && r.data.ok) {
          relState.pollErrCount = 0;
          relState.syncState = r.data.state;
          relState.cachedLibs = r.data.libs || relState.cachedLibs;
          relState.libStatus = r.data.status || relState.libStatus;
          relState.totalRel = r.data.total_rel || 0;
          $("cnt-rel-libs").textContent = String(relState.cachedLibs.length);
          $("rel-cache-badge").textContent = `SQLite Cache: ${relState.cachedLibs.length} lib · ${relState.totalRel} relasi`;
          if (relState.tab === "sync" && $("rel-modal").classList.contains("open")) {
            renderRelModalBody();
          }
          if (!r.data.state.running) {
            stopRelSyncPolling();
            if (r.data.state.error) {
              relState.autoReanalyze = false;
              showToast(`Sync error: ${r.data.state.error}`);
            } else {
              showToast("Sinkronisasi Shared Cache selesai! Memuat hasil relasi…");
              if (relState.autoReanalyze && $("rel-modal").classList.contains("open") && ($("rel-inp-tgts").value || "").trim()) {
                relState.autoReanalyze = false;
                relState.tab = relState.returnTabAfterSync || "callee";
                runRelAnalyze(true);
              }
            }
            return;
          }
          relState.pollTimer = setTimeout(pollTick, 1000);
          return;
        }
        relState.pollErrCount++;
      } catch (_) {
        relState.pollErrCount++;
      }
      if (relState.pollErrCount >= 3) {
        stopRelSyncPolling();
        return;
      }
      relState.pollTimer = setTimeout(pollTick, 1500);
    };
    relState.pollTimer = setTimeout(pollTick, 1000);
  }

  async function triggerRelMissingSync(libsCsvStr, returnTab = "callee") {
    if (!libsCsvStr || !state.connected) return false;
    relState.autoReanalyze = true;
    relState.returnTabAfterSync = returnTab;
    relState.tab = "sync";
    const r = await apiFetch("/api/rel/sync", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ libraries: libsCsvStr, mode: "incremental" }),
    });
    if (r.ok && r.data && r.data.ok) {
      showToast(r.data.message || "Auto-Sync cache (DSPOBJD + DSPDBR + DSPPGMREF *ALL) dimulai…");
      startRelSyncPolling();
      renderRelModalBody();
      return true;
    }
    if (r.status === 409) {
      showToast((r.data && r.data.error) || "Sinkronisasi sedang berjalan — menunggu selesai…");
      startRelSyncPolling();
      renderRelModalBody();
      return true;
    }
    relState.autoReanalyze = false;
    showToast((r.data && r.data.error) || "Gagal memulai sinkronisasi.");
    return false;
  }

  async function runRelAnalyze(skipAutoSync = false) {
    const libs = ($("rel-inp-libs").value || "").trim();
    const tgts = ($("rel-inp-tgts").value || "").trim();
    if (!tgts) {
      showToast("Masukkan minimal 1 Target Objek/File.");
      return;
    }
    const seq = ++state.reqSeq.relAnalyze;
    try {
      const r = await apiFetch("/api/rel/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ libraries: libs, targets: tgts }),
        abortKey: "relAnalyze",
      });
      if (r.aborted || seq !== state.reqSeq.relAnalyze) return;
      if (r.ok && r.data && r.data.ok) {
        relState.lastResult = r.data.result;
        relState.treeResult = null;
        relState.lastLibs = r.data.scope_libs || [];
        relState.missingLibs = r.data.missing_libs || [];
        if (!libs && relState.lastLibs.length) $("rel-inp-libs").value = relState.lastLibs.join(", ");
        const missNote = relState.missingLibs.length ? ` · ⚠ ${relState.missingLibs.length} lib belum di-sync` : "";
        $("rel-speed-info").textContent = `⚡ ${r.data.result.elapsed_ms} ms (Shared Cache)${missNote}`;
        const prevTab = (relState.tab === "sync") ? (relState.returnTabAfterSync || "callee") : relState.tab;
        relState.tab = prevTab;
        renderRelModalBody();
        if (relState.tab === "tree") {
          runRelImpactTree();
        } else if (relState.tab === "lfkeys") {
          loadRelLfKeysIfNeeded();
        }

        // v8.2: Auto-Sync otomatis seperti skrip CLI jika ONLINE & ada library belum masuk cache
        const autoSyncOn = !!($("chk-rel-autosync") && $("chk-rel-autosync").checked);
        if (!skipAutoSync && autoSyncOn && state.connected && relState.missingLibs.length > 0) {
          await triggerRelMissingSync(($("rel-inp-libs").value || "").trim() || relState.missingLibs.join(", "), prevTab);
        }
      } else {
        showToast((r.data && r.data.error) || "Gagal menganalisis relasi.");
      }
    } catch (e) {
      if (seq === state.reqSeq.relAnalyze) showToast(`Gagal menghubungi server: ${e}`);
    }
  }

  async function downloadRelExport(fmt) {
    const libs = ($("rel-inp-libs").value || "").trim();
    const tgts = ($("rel-inp-tgts").value || "").trim();
    if (!tgts) return;
    try {
      const r = await apiFetch("/api/rel/export", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ libraries: libs, targets: tgts, format: fmt }),
      });
      if (!r.ok) { showToast((r.data && r.data.error) || "Gagal mengekspor laporan relasi."); return; }
      const blob = await r.res.blob();
      const disp = r.res.headers.get("content-disposition") || "";
      const m = disp.match(/filename="([^"]+)"/);
      const fname = m ? m[1] : `relasi.${fmt}`;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(`Berhasil mengunduh ${fname}`);
    } catch (e) {
      showToast(`Gagal export relasi: ${e}`);
    }
  }

  // Relasi Objek aktif mandiri sejak awal (tidak bergantung login / Baca Source!)
  refreshRelLibsInfo();
  $("btn-relasi").onclick = async () => {
    if (OFFLINE_MODE) {
      showToast("Relasi Objek memakai Shared Cache server — buka melalui server lokal/LAN.");
      return;
    }
    await refreshRelLibsInfo();
    // Samakan dahulu isi Lib & Obj dengan tampilan depan!
    const frontLibs = ($("inp-libs") && $("inp-libs").value || "").trim();
    const frontObj = ($("inp-obj") && $("inp-obj").value || "").trim();
    if (frontLibs) {
      $("rel-inp-libs").value = frontLibs;
    } else if (!$("rel-inp-libs").value.trim() && relState.cachedLibs.length) {
      $("rel-inp-libs").value = relState.cachedLibs.join(", ");
    }
    if (frontObj) {
      $("rel-inp-tgts").value = frontObj;
    } else if (!$("rel-inp-tgts").value.trim() && state.payload && state.payload.meta && state.payload.meta.program) {
      $("rel-inp-tgts").value = state.payload.meta.program.split("/").pop();
    }
    $("rel-modal").classList.add("open");
    renderRelModalBody();
    if ($("rel-inp-tgts").value.trim() && ($("rel-inp-libs").value.trim() || relState.cachedLibs.length)) {
      runRelAnalyze();
    }
  };
  $("btn-rel-close").onclick = () => $("rel-modal").classList.remove("open");
  $("btn-rel-close-top").onclick = () => $("rel-modal").classList.remove("open");
  $("reltab-callee").onclick = () => { relState.tab = "callee"; renderRelModalBody(); };
  $("reltab-caller").onclick = () => { relState.tab = "caller"; renderRelModalBody(); };
  async function runRelImpactTree() {
    const libs = ($("rel-inp-libs").value || "").trim();
    const tgts = ($("rel-inp-tgts").value || "").trim();
    if (!tgts) { showToast("Masukkan Target Objek/File terlebih dahulu."); return; }
    const seq = ++state.reqSeq.relTree;
    relState.treeLoading = true;
    relState.treeError = "";
    renderRelModalBody();
    try {
      const r = await apiFetch("/api/rel/impact-tree", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ libraries: libs, targets: tgts, max_depth: relState.treeDepth, direction: relState.treeDir }),
        abortKey: "relTree",
      });
      if (r.aborted || seq !== state.reqSeq.relTree) return;
      if (r.ok && r.data && r.data.ok) {
        relState.treeResult = r.data.tree_result;
        relState.treeError = "";
      } else {
        relState.treeError = (r.data && r.data.error) || "Gagal membangun Impact Tree.";
        showToast(relState.treeError);
      }
    } catch (e) {
      if (seq === state.reqSeq.relTree) {
        relState.treeError = `Gagal membangun Impact Tree: ${e}`;
        showToast(relState.treeError);
      }
    } finally {
      if (seq === state.reqSeq.relTree) {
        relState.treeLoading = false;
        renderRelModalBody();
      }
    }
  }
  async function loadRelLfKeysIfNeeded() {
    const res = relState.lastResult;
    const lfDetails = (res && res.lf_details) || [];
    const pending = lfDetails.filter((it) => !it.keys_loaded);
    if (!pending.length || !state.connected || relState.lfKeysLoading) return;
    relState.lfKeysLoading = true;
    renderRelModalBody();
    try {
      const r = await apiFetch("/api/rel/lf-keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          lfs: pending.slice(0, 80).map((it) => ({ lf_lib: it.lf_lib, lf_name: it.lf_name })),
        }),
      });
      if (r.ok && r.data && r.data.ok && r.data.keys_map) {
        const km = r.data.keys_map;
        lfDetails.forEach((it) => {
          const ki = km[`${it.lf_lib}/${it.lf_name}`];
          if (ki) {
            it.keys_loaded = true;
            it.unique = !!ki.unique;
            it.keys = ki.keys || [];
            it.select_omit = ki.select_omit || [];
          }
        });
      }
    } catch (_) {
    } finally {
      relState.lfKeysLoading = false;
      if (relState.tab === "lfkeys") renderRelModalBody();
    }
  }

  $("reltab-var").onclick = () => { relState.tab = "var"; renderRelModalBody(); };
  if ($("reltab-lfkeys")) $("reltab-lfkeys").onclick = () => {
    relState.tab = "lfkeys";
    renderRelModalBody();
    loadRelLfKeysIfNeeded();
  };
  $("reltab-tree").onclick = () => {
    relState.tab = "tree";
    if (!relState.treeResult && relState.lastResult && (relState.lastResult.data || []).length) {
      const totCee = relState.lastResult.data.reduce((a, d) => a + (d.callees || []).length + (d.lf_pairs || []).length, 0);
      const totCer = relState.lastResult.data.reduce((a, d) => a + (d.callers || []).length, 0);
      if (totCee === 0 && totCer > 0) relState.treeDir = "upstream";
    }
    renderRelModalBody();
    if (!relState.treeResult && ($("rel-inp-tgts").value || "").trim()) runRelImpactTree();
  };
  $("reltab-sync").onclick = async () => {
    relState.tab = "sync";
    await refreshRelLibsInfo();
    try {
      const r = await apiFetch("/api/rel/sync-status");
      if (r.ok && r.data && r.data.ok) {
        relState.syncState = r.data.state;
        if (r.data.state.running) startRelSyncPolling();
      }
    } catch (_) {}
    renderRelModalBody();
  };
  $("btn-rel-use-all-libs").onclick = () => {
    if (relState.cachedLibs.length) {
      $("rel-inp-libs").value = relState.cachedLibs.join(", ");
      showToast(`Scope diisi ${relState.cachedLibs.length} library dari Shared Cache.`);
    } else {
      showToast("Belum ada library di Shared Cache server.");
    }
  };
  $("rel-query-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    runRelAnalyze();
  });
  $("btn-rel-exp-xlsx").onclick = () => downloadRelExport("xlsx");
  $("btn-rel-exp-csv").onclick = () => downloadRelExport("csv");
  $("btn-rel-exp-txt").onclick = () => downloadRelExport("txt");

  $("rel-body").addEventListener("change", async (ev) => {
    if (ev.target && (ev.target.id === "sel-itree-dir" || ev.target.id === "sel-itree-depth")) {
      const sDir = $("sel-itree-dir");
      const sDep = $("sel-itree-depth");
      if (sDir) relState.treeDir = sDir.value;
      if (sDep) relState.treeDepth = Number(sDep.value || 3);
      if (($("rel-inp-tgts").value || "").trim()) await runRelImpactTree();
    }
  });

  $("rel-body").addEventListener("click", async (ev) => {
    const focusObjBtn = ev.target.closest("[data-rel-focus-obj]");
    if (focusObjBtn) {
      const ref = focusObjBtn.dataset.relFocusObj || "";
      if (ref) {
        $("rel-inp-tgts").value = ref;
        runRelAnalyze(true);
      }
      return;
    }

    const switchDirBtn = ev.target.closest("[data-itree-switch-dir]");
    if (switchDirBtn) {
      relState.treeDir = switchDirBtn.dataset.itreeSwitchDir || "upstream";
      await runRelImpactTree();
      return;
    }

    const buildTreeBtn = ev.target.closest("[data-itree-build]");
    if (buildTreeBtn) {
      const sDir = $("sel-itree-dir");
      const sDep = $("sel-itree-depth");
      if (sDir) relState.treeDir = sDir.value;
      if (sDep) relState.treeDepth = Number(sDep.value || 3);
      await runRelImpactTree();
      return;
    }

    const gotoVarBtn = ev.target.closest("[data-rel-goto-var]");
    if (gotoVarBtn) {
      relState.tab = "var";
      renderRelModalBody();
      return;
    }

    const readBtn = ev.target.closest("[data-rel-read-flow]");
    if (readBtn) {
      const pgm = (readBtn.dataset.relReadFlow || "").trim();
      if (!pgm || pgm.toUpperCase() === "*VARIABLE") {
        relState.tab = "var";
        renderRelModalBody();
        return;
      }
      if (!state.connected) {
        showToast(`Silakan Login AS/400 dulu untuk membuka source ${pgm}.`);
        return;
      }
      readBtn.disabled = true;
      const ok = await drillDownProgram(pgm, state.selectedLineIdx);
      readBtn.disabled = false;
      if (ok) {
        $("rel-modal").classList.remove("open");
      }
      return;
    }

    const openLoginBtn = ev.target.closest("[data-rel-open-login]");
    if (openLoginBtn) {
      $("login-err").textContent = "";
      $("login-modal").classList.add("open");
      setTimeout(() => $("login-host").focus(), 40);
      return;
    }

    const syncMissBtn = ev.target.closest("[data-rel-sync-missing]");
    if (syncMissBtn) {
      const libs = ($("rel-inp-libs").value || "").trim() || (relState.missingLibs || []).join(", ");
      if (!libs) { showToast("Isi kolom Lib (*LIBL) di atas terlebih dahulu."); return; }
      await triggerRelMissingSync(libs, relState.tab === "sync" ? "caller" : relState.tab);
      return;
    }

    const valBtn = ev.target.closest("[data-rel-validate]");
    if (valBtn) {
      const libs = ($("rel-inp-libs").value || "").trim() || relState.cachedLibs.join(", ");
      if (!libs) { showToast("Isi kolom Lib (*LIBL) di atas terlebih dahulu."); return; }
      relState.validating = true;
      renderRelModalBody();
      try {
        const r = await apiFetch("/api/rel/validate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ libraries: libs }),
        });
        if (r.ok && r.data && r.data.ok) {
          relState.validateReport = r.data.report;
          const rp = r.data.report;
          showToast(
            rp.any_changes
              ? `Validasi selesai (${rp.elapsed_ms} ms): ditemukan ${rp.total_delta_pgms} PGM & ${rp.total_delta_files} FILE berubah.`
              : `Validasi selesai (${rp.elapsed_ms} ms): ✔ Semua library sudah 100% sinkron!`
          );
        } else {
          showToast((r.data && r.data.error) || "Gagal menjalankan validasi cache.");
        }
      } catch (e) {
        showToast(`Gagal menghubungi server saat validasi: ${e}`);
      } finally {
        relState.validating = false;
        renderRelModalBody();
      }
      return;
    }

    const syncBtn = ev.target.closest("[data-rel-sync]");
    if (syncBtn) {
      relState.validateReport = null;
      const mode = syncBtn.dataset.relSync;
      const libs = ($("rel-inp-libs").value || "").trim();
      if (!libs) { showToast("Isi kolom Lib (*LIBL) di atas terlebih dahulu."); return; }
      relState.autoReanalyze = !!($("rel-inp-tgts").value || "").trim();
      const r = await apiFetch("/api/rel/sync", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ libraries: libs, mode }),
      });
      if (r.ok && r.data && r.data.ok) {
        showToast(r.data.message || "Sync dimulai…");
        startRelSyncPolling();
      } else {
        showToast((r.data && r.data.error) || "Gagal memulai sync.");
        if (r.status === 409) startRelSyncPolling();
        else relState.autoReanalyze = false;
      }
      return;
    }

    const traceBtn = ev.target.closest("[data-rel-trace-pgm]");
    if (traceBtn) {
      const tLib = traceBtn.dataset.relTraceLib;
      const tPgm = traceBtn.dataset.relTracePgm;
      traceBtn.disabled = true;
      traceBtn.textContent = "⏳ Tracing…";
      const r = await apiFetch("/api/rel/trace-var", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_lib: tLib, target_pgm: tPgm, libraries: $("rel-inp-libs").value }),
      });
      if (r.ok && r.data && r.data.ok) {
        showToast(`Trace *VARIABLE ${tLib}/${tPgm} selesai & disimpan ke Shared Cache.`);
        await runRelAnalyze();
      } else {
        showToast((r.data && r.data.error) || "Gagal trace *VARIABLE.");
        traceBtn.disabled = false;
        traceBtn.textContent = "⚡ Trace *VARIABLE Sekarang";
      }
    }
  });

  $("btn-exp-xlsx").onclick = () => downloadExport("impact.xlsx");

  $("btn-ds-spec").onclick = openDsModal;
  $("btn-ds-close").onclick = () => $("ds-modal").classList.remove("open");
  $("btn-ds-close-top").onclick = () => $("ds-modal").classList.remove("open");
  $("dstab-table").onclick = () => { dsState.tab = "table"; renderDsPreview(); };
  $("dstab-json").onclick = () => { dsState.tab = "json"; renderDsPreview(); };

  $("ds-filter").addEventListener("input", () => {
    dsState.filter = $("ds-filter").value || "";
    renderDsCatalogList();
  });

  $("btn-ds-sel-all").onclick = () => {
    for (const c of getFilteredDsCatalog()) dsState.selectedIds.add(c.id);
    resolveSelectedDsSpecs();
  };
  $("btn-ds-sel-none").onclick = () => {
    dsState.selectedIds.clear();
    renderDsCatalogList();
    renderDsPreview();
  };

  $("ds-cat-list").addEventListener("click", (ev) => {
    const item = ev.target.closest("[data-ds-id]");
    if (!item) return;
    const id = item.dataset.dsId;
    if (dsState.selectedIds.has(id)) {
      dsState.selectedIds.delete(id);
    } else {
      dsState.selectedIds.add(id);
    }
    resolveSelectedDsSpecs();
  });

  $("btn-ds-copy-txt").onclick = () => {
    const specs = dsState.catalog.filter(c => dsState.selectedIds.has(c.id)).map(c => dsState.resolvedMap.get(c.id)).filter(Boolean);
    copyTextSafe(buildDsClientTableText(specs), `Tabel Spec ${specs.length} DS disalin.`);
  };
  $("btn-ds-copy-json").onclick = () => {
    const specs = dsState.catalog.filter(c => dsState.selectedIds.has(c.id)).map(c => dsState.resolvedMap.get(c.id)).filter(Boolean);
    copyTextSafe(buildDsClientJsonText(specs), `JSON Payload ${specs.length} DS disalin.`);
  };

  $("btn-ds-exp-txt").onclick = () => downloadDsExport("txt");
  $("btn-ds-exp-json").onclick = () => downloadDsExport("json");
  $("btn-ds-exp-xlsx").onclick = () => downloadDsExport("xlsx");
  $("btn-ds-exp-csv").onclick = () => downloadDsExport("csv");

  if (!OFFLINE_MODE) {
    $("ds-load-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const objs = ($("ds-inp-obj").value || "").trim();
      const libs = ($("ds-inp-libs").value || "").trim();
      if (!objs) {
        showToast("Masukkan nama Object Program (mis. PGM1, PGM2).");
        return;
      }
      const btn = $("btn-ds-add");
      btn.disabled = true;
      btn.textContent = "Memuat…";
      $("ds-load-status").textContent = "Membaca source ke RAM…";
      try {
        const r = await apiFetch("/api/ds/load", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ libraries: libs, objects: objs, mode: "append" }),
        });
        if (r.ok && r.data && r.data.ok) {
          syncDsCatalogFromList(r.data.catalog || [], false);
          if (r.data.added_count > 0 && dsState.filter && getFilteredDsCatalog().length === 0) {
            dsState.filter = "";
            if ($("ds-filter")) $("ds-filter").value = "";
          }
          renderDsCatalogList();
          const notes = [];
          if ((r.data.not_found || []).length) notes.push(`Source tidak ditemukan: ${r.data.not_found.join(", ")}`);
          if ((r.data.no_ds || []).length) notes.push(`Tidak ada deklarasi DS: ${r.data.no_ds.join(", ")}`);
          if ((r.data.invalid || []).length) notes.push(`Nama objek tidak valid: ${r.data.invalid.join(", ")}`);
          if ((r.data.missing_lib || []).length) notes.push(`Isi Lib (*LIBL) dulu untuk: ${r.data.missing_lib.join(", ")}`);
          const noteStr = notes.length ? ` · ${notes.join(" · ")}` : "";
          $("ds-load-status").textContent = `+${r.data.added_count} DS dari ${(r.data.loaded || []).join(", ") || "-"}${noteStr}`;
          if (r.data.added_count > 0) {
            showToast(`+${r.data.added_count} DS ditambahkan ke katalog.`);
          } else {
            showToast(notes.length ? notes[0] : "0 DS ditemukan pada objek yang dimasukkan.");
          }
        } else if (r.data && r.data.connection_lost) {
          updateConnUI({ connected: false });
          $("ds-load-status").textContent = "Koneksi terputus.";
          showToast(r.data.error || "Koneksi AS/400 terputus.");
        } else {
          $("ds-load-status").textContent = (r.data && r.data.error) || "Gagal memuat DS.";
          showToast((r.data && r.data.error) || "Gagal memuat DS.");
        }
      } catch (e) {
        $("ds-load-status").textContent = "Server tidak merespons.";
      } finally {
        btn.disabled = false;
        btn.textContent = "+ Muat / Tambah";
      }
    });

    $("btn-ds-clear").onclick = async () => {
      try {
        await apiFetch("/api/ds/clear", { method: "POST" });
      } catch (_) {}
      dsState.resolvedMap.clear();
      syncDsCatalogFromList([], true);
      $("ds-load-status").textContent = "Katalog DS & cache PF RAM dibersihkan.";
      renderDsCatalogList();
      renderDsPreview();
    };
  }

  $("impact-body").addEventListener("click", (ev) => {
    const dr = ev.target.closest("[data-impact-drill]");
    if (dr) {
      $("impact-modal").classList.remove("open");
      drillDownProgram(dr.dataset.impactDrill, Number(dr.dataset.impactFrom || -1));
      return;
    }
    const chip = ev.target.closest("[data-impact-idx]");
    if (!chip) return;
    const idx = Number(chip.dataset.impactIdx);
    $("impact-modal").classList.remove("open");
    if (state.tab !== "clean") switchTab("clean");
    ensureLineVisible(idx);
    const l = state.payload && state.payload.lines[idx];
    const bid = l ? (l.block_id || l.owner_block_id || "") : "";
    highlightBlock(bid, idx, true);
  });

  $("btn-collapse-sr").onclick = () => {
    if (!state.payload) return;
    const changed = [];
    for (const [bid, blk] of Object.entries(state.payload.blocks)) {
      if (blk.kind === "SR" || blk.kind === "PROC") {
        state.collapsedBlocks.add(bid);
        changed.push(bid);
      }
    }
    if (state.rowMap.size > 0) {
      for (const bid of changed) _syncFoldRowDom(bid);
      applyVisibilityFilters();
    } else {
      renderCodeCanvas();
    }
  };
  $("btn-expand-all").onclick = () => {
    const prev = Array.from(state.collapsedBlocks);
    state.collapsedBlocks.clear();
    if (state.rowMap.size > 0) {
      for (const bid of prev) _syncFoldRowDom(bid);
      applyVisibilityFilters();
    } else {
      renderCodeCanvas();
    }
  };

  $("btn-exp-clean").onclick = () => downloadExport("clean");
  $("btn-exp-marked").onclick = () => downloadExport("marked");
  $("btn-exp-html").onclick = () => downloadExport("html");

  let searchDebounceTimer = null;
  $("inp-search").addEventListener("input", () => {
    clearTimeout(searchDebounceTimer);
    const val = ($("inp-search").value || "").trim();
    if (!val) {
      runSearch(false);
      return;
    }
    searchDebounceTimer = setTimeout(() => runSearch(true), 180);
  });
  $("inp-search").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      clearTimeout(searchDebounceTimer);
      if (state.searchQuery === ($("inp-search").value || "").trim().toLowerCase() && state.searchHits.length) {
        goToSearchHit(state.searchPos + (ev.shiftKey ? -1 : 1));
      } else {
        runSearch(true);
      }
    }
  });
  $("btn-search-next").onclick = () => goToSearchHit(state.searchPos + 1);
  $("btn-search-prev").onclick = () => goToSearchHit(state.searchPos - 1);
  $("btn-search-mode").onclick = () => {
    state.searchFilterMode = !state.searchFilterMode;
    $("btn-search-mode").textContent = state.searchFilterMode ? "Filter" : "Loncat";
    runSearch(false);
  };

  $("code-scroll").addEventListener("click", (ev) => {
    const foldEl = ev.target.closest("[data-fold-bid]");
    if (foldEl) {
      ev.stopPropagation();
      toggleBlockCollapse(foldEl.dataset.foldBid);
      return;
    }
    const drillEl = ev.target.closest(".code-drill");
    if (drillEl) {
      ev.stopPropagation();
      const row = ev.target.closest(".code-row");
      const fromIdx = row ? Number(row.dataset.idx) : -1;
      drillDownProgram(drillEl.dataset.drillPgm, fromIdx);
      return;
    }
    const jumpEl = ev.target.closest(".code-jump");
    if (jumpEl) {
      ev.stopPropagation();
      const row = ev.target.closest(".code-row");
      const fromIdx = row ? Number(row.dataset.idx) : -1;
      jumpToRoutine(jumpEl.dataset.jumpKind, jumpEl.dataset.jumpTarget, fromIdx);
      return;
    }
    const row = ev.target.closest(".code-row");
    if (!row) return;
    const idx = Number(row.dataset.idx);
    const bid = row.dataset.bid || row.dataset.obid || "";
    highlightBlock(bid, idx, false);
  });

  $("code-scroll").addEventListener("dblclick", () => {
    if (!state.payload) return;
    const selObj = window.getSelection ? window.getSelection() : null;
    let sel = selObj ? selObj.toString().trim().toUpperCase() : "";
    // Coba perluas ke nama QUALIFIED (mis. DSin.usid) bila kata yang diklik berada di sisi titik
    if (selObj && selObj.anchorNode && selObj.anchorNode.nodeType === 3) {
      const txt = selObj.anchorNode.textContent || "";
      let sIdx = Math.min(selObj.anchorOffset, selObj.focusOffset);
      let eIdx = Math.max(selObj.anchorOffset, selObj.focusOffset);
      const isIdChar = (ch) => /[A-Za-z0-9#@$_.*&]/.test(ch);
      while (sIdx > 0 && isIdChar(txt[sIdx - 1])) sIdx--;
      while (eIdx < txt.length && isIdChar(txt[eIdx])) eIdx++;
      const expanded = txt.slice(sIdx, eIdx).replace(/^\.+|\.+$/g, "").toUpperCase();
      if (/^(?:\*IN[0-9]{2}|&[A-Z#@$][A-Z0-9#@$_]*|[A-Z#@$][A-Z0-9#@$_]*(?:\.[A-Z#@$][A-Z0-9#@$_]*)*)$/.test(expanded)) {
        sel = expanded;
      }
    }
    if (/^(?:\*IN[0-9]{2}|&[A-Z#@$][A-Z0-9#@$_]{1,30}|[A-Z#@$][A-Z0-9#@$_]{1,30}(?:\.[A-Z#@$][A-Z0-9#@$_]{1,30})*)$/.test(sel)) {
      state.wuVarName = sel;
      switchRightTab("wu");
      showToast(`Where-Used untuk ${sel}`);
    }
  });

  $("outline-body").addEventListener("click", (ev) => {
    const copyBtn = ev.target.closest("[data-copy-list]");
    if (copyBtn && state.payload) {
      ev.stopPropagation();
      const which = copyBtn.dataset.copyList;
      const items = which === "soft" ? (state.payload.outline.soft_unused || []) : (state.payload.outline.warnings || []);
      const title = which === "soft" ? "DAFTAR UNUSED DECLARATIONS" : "DAFTAR WARNINGS";
      const lines = [`=== ${title} — ${state.payload.meta.program} (${items.length} item) ===`];
      for (const it of items) {
        lines.push(`SEQ ${it.seq} | [${it.kind}] ${it.name} — ${it.reason}`);
      }
      copyTextSafe(lines.join("\n"), `${items.length} item ${which === "soft" ? "Unused Decl" : "Warnings"} disalin.`);
      return;
    }
    const focusBtn = ev.target.closest("[data-focus-bid]");
    if (focusBtn) {
      ev.stopPropagation();
      const bid = focusBtn.dataset.focusBid;
      setFocusBlock(state.focusBlockId === bid ? "" : bid);
      return;
    }
    const catEl = ev.target.closest("[data-audit-cat]");
    if (catEl) {
      const cat = catEl.dataset.auditCat;
      if (state.tab !== "audit") switchTab("audit");
      const banner = $("code-scroll").querySelector(`.del-banner[data-banner-cat="${CSS.escape(cat)}"]`);
      if (banner) banner.scrollIntoView({ behavior: "smooth", block: "center" });
      return;
    }
    const softEl = ev.target.closest("[data-soft-idx]");
    if (softEl) {
      const idx = Number(softEl.dataset.softIdx);
      if (state.tab !== "clean") switchTab("clean");
      ensureLineVisible(idx);
      const l = state.payload && state.payload.lines[idx];
      highlightBlock(l ? (l.block_id || l.owner_block_id || "") : "", idx, true);
      return;
    }
    const warnEl = ev.target.closest("[data-warn-idx]");
    if (warnEl) {
      const idx = Number(warnEl.dataset.warnIdx);
      const wkind = warnEl.dataset.warnKind || "";
      const wname = warnEl.dataset.warnName || "";
      if (state.tab !== "clean") switchTab("clean");
      ensureLineVisible(idx);
      const l = state.payload && state.payload.lines[idx];
      highlightBlock(l ? (l.block_id || l.owner_block_id || "") : "", idx, true);
      if (wkind === "WRITE_ONLY_VAR" || wkind === "WRITE_ONLY_IND") {
        state.wuVarName = wname;
        switchRightTab("wu");
      }
      return;
    }
    const navEl = ev.target.closest("[data-nav-idx]");
    if (!navEl) return;
    const idx = Number(navEl.dataset.navIdx);
    const alive = navEl.dataset.navAlive === "1";
    const bid = navEl.dataset.navBid || "";
    if (!alive && state.tab !== "audit") {
      switchTab("audit");
    } else if (alive && state.tab !== "clean") {
      switchTab("clean");
    }
    ensureLineVisible(idx);
    highlightBlock(bid, idx, true);
  });

  $("breadcrumb-trail").addEventListener("click", (ev) => {
    const pb = ev.target.closest("[data-prog-back]");
    if (pb) {
      returnToProgramHistory(Number(pb.dataset.progBack));
      return;
    }
    const bc = ev.target.closest("[data-bc-bid]");
    if (!bc || !state.payload) return;
    const bid = bc.dataset.bcBid;
    const blk = state.payload.blocks[bid];
    if (blk) {
      ensureLineVisible(blk.open_idx);
      highlightBlock(bid, blk.open_idx, true);
    }
  });

  $("inspector-body").addEventListener("click", (ev) => {
    const jmp = ev.target.closest("[data-insp-jump-kind]");
    if (jmp) {
      jumpToRoutine(jmp.dataset.inspJumpKind, jmp.dataset.inspJumpTarget, Number(jmp.dataset.fromIdx || -1));
      return;
    }
    const item = ev.target.closest("[data-insp-idx]");
    if (!item) return;
    const idx = Number(item.dataset.inspIdx);
    if (item.dataset.pushHist === "1") pushJumpHistory(state.selectedLineIdx);
    if (state.tab !== "clean") switchTab("clean");
    ensureLineVisible(idx);
    const l = state.payload && state.payload.lines[idx];
    const bid = item.dataset.inspBid || (l ? (l.block_id || l.owner_block_id || "") : "");
    highlightBlock(bid, idx, true);
  });

  document.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "f") {
      ev.preventDefault();
      $("inp-search").focus();
      $("inp-search").select();
    } else if (ev.altKey && ev.key === "ArrowLeft") {
      ev.preventDefault();
      jumpBack();
    } else if (ev.key === "Escape") {
      $("impact-modal").classList.remove("open");
      $("diagram-modal").classList.remove("open");
      $("ds-modal").classList.remove("open");
      $("rel-modal").classList.remove("open");
      $("diff-modal").classList.remove("open");
      $("login-modal").classList.remove("open");
      $("history-menu").classList.remove("open");
    }
  });

  if (!OFFLINE_MODE) {
    // Catatan: TIDAK menutup sesi saat pagehide karena event ini juga terpicu saat refresh (F5).
    // Sesi yang ditinggalkan dibersihkan otomatis oleh idle reaper server (SESSION_IDLE_TIMEOUT).

    $("btn-login-open").onclick = () => {
      $("login-err").textContent = "";
      $("login-modal").classList.add("open");
      setTimeout(() => $("login-host").focus(), 40);
    };
    $("btn-login-cancel").onclick = () => $("login-modal").classList.remove("open");

    $("login-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const btn = $("btn-login-submit");
      btn.disabled = true;
      btn.textContent = "Menghubungkan…";
      $("login-err").textContent = "";
      try {
        const r = await apiFetch("/api/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            host: $("login-host").value.trim(),
            user: $("login-user").value.trim(),
            password: $("login-pass").value,
          }),
        });
        $("login-pass").value = "";
        if (r.ok && r.data.ok) {
          updateConnUI(r.data.connection);
          $("login-modal").classList.remove("open");
          showToast(r.data.message || "Terhubung ke AS/400.");
          $("inp-obj").focus();
        } else if (r.status === 403 && r.data && r.data.session_expired) {
          $("login-err").textContent = "Sesi kadaluarsa karena idle. Silakan refresh (F5) halaman ini lalu login lagi.";
        } else {
          $("login-err").textContent = (r.data && r.data.error) || "Login gagal.";
        }
      } catch (e) {
        $("login-err").textContent = "Server tidak merespons.";
      } finally {
        btn.disabled = false;
        btn.textContent = "Hubungkan";
      }
    });

    $("btn-logout").onclick = async () => {
      stopRelSyncPolling();
      try {
        await apiFetch("/api/logout", { method: "POST" });
      } catch (_) {}
      updateConnUI({ connected: false });
      state.payload = null;
      state.selectedBlockId = "";
      state.selectedLineIdx = -1;
      state.wuVarName = "";
      state.collapsedBlocks.clear();
      state.rowMap.clear();
      state.lineSearchText.clear();
      state.highlightedIdxs = [];
      state.searchQuery = "";
      state.searchHits = [];
      state.searchPos = -1;
      if ($("search-meta")) $("search-meta").textContent = "0/0";
      if ($("meta-inline")) $("meta-inline").innerHTML = "";
      state.progHistory = [];
      state.progMemCache.clear();
      state.activeCacheKey = "";
      updateRamCacheBadge();
      relState.lastResult = null;
      relState.treeResult = null;
      relState.validateReport = null;
      relState.syncState = null;
      if (typeof diffState !== "undefined") diffState.lastData = null;
      if ($("btn-diff-exp-html")) $("btn-diff-exp-html").disabled = true;
      if ($("btn-diff-exp-txt")) $("btn-diff-exp-txt").disabled = true;
      $("inp-libs").value = "";
      $("focus-banner").classList.remove("show");
      $("code-scroll").innerHTML = `<div class="empty-state"><h2>Sesi Anda Ditutup</h2><p>Koneksi ODBC Anda telah ditutup dan seluruh cache RAM untuk sesi ini dibersihkan.</p></div>`;
      $("cnt-clean").textContent = "0";
      $("cnt-audit").textContent = "0";
      $("cnt-impact").textContent = "0";
      $("cnt-unused").textContent = "0";
      renderOutline();
      renderInspector("");
      renderBreadcrumb("");
      $("btn-impact").disabled = true;
      pfState.expandedKeys.clear();
      $("btn-diagram").disabled = true;
      dsState.resolvedMap.clear();
      syncDsCatalogFromList([], true);
      $("btn-ds-spec").disabled = true;
      $("btn-toggle-unused").disabled = true;
      $("btn-toggle-decl").disabled = true;
      $("btn-exp-clean").disabled = true;
      $("btn-exp-marked").disabled = true;
      $("btn-exp-xlsx").disabled = true;
      $("btn-exp-html").disabled = true;
      showToast("Logout berhasil & RAM sesi dibersihkan.");
    };

    $("analyze-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const prevHist = state.progHistory.slice();
      const ok = await executeAnalyze($("inp-libs").value, $("inp-obj").value, null, -1, false);
      if (ok) {
        state.progHistory = [];
        if ($("btn-back")) $("btn-back").disabled = (state.jumpHistory.length === 0);
        renderBreadcrumb(state.selectedBlockId || "");
      } else {
        state.progHistory = prevHist;
      }
    });

    $("btn-analyze-refresh").onclick = async () => {
      const libs = ($("inp-libs").value || "").trim();
      const obj = ($("inp-obj").value || "").trim() || ((state.payload && state.payload.meta && state.payload.meta.program) || "");
      if (!obj) {
        showToast("Belum ada objek yang dibuka untuk di-refresh.");
        return;
      }
      await executeAnalyze(libs, obj, null, state.selectedLineIdx, true);
    };

    /* ============================================================
       v8.0 FITUR 1: QUICK CHIPS PRESET (localStorage + config.json)
       ============================================================ */
    const PRESET_LS_KEY = "rpgflow_v8_lib_presets";

    function renderPresetChips(list) {
      state.libPresets = Array.isArray(list) ? list : [];
      try { localStorage.setItem(PRESET_LS_KEY, JSON.stringify(state.libPresets)); } catch (_) {}
      const wrap = $("preset-chips");
      if (!wrap) return;
      if (!state.libPresets.length) {
        wrap.innerHTML = `<span style="font-size:11px;color:var(--text-dim);">(belum ada)</span>`;
        return;
      }
      wrap.innerHTML = state.libPresets.map(p =>
        `<span class="preset-chip" data-preset-libs="${escHtml(p.libs)}" title="${escHtml(p.libs)}">` +
        `<strong>${escHtml(p.name)}</strong>` +
        `<span class="preset-chip-del local-only" data-preset-del="${escHtml(p.id)}" title="Hapus preset ${escHtml(p.name)}">×</span></span>`
      ).join("");
    }

    async function loadLibPresets() {
      let localList = [];
      try { localList = JSON.parse(localStorage.getItem(PRESET_LS_KEY) || "[]"); } catch (_) {}
      renderPresetChips(localList);
      try {
        const r = await apiFetch("/api/config/presets");
        if (r.ok && r.data && r.data.ok) {
          const srvList = r.data.presets || [];
          if (srvList.length) {
            renderPresetChips(srvList);
          } else if (localList.length) {
            for (const p of localList) {
              try {
                await apiFetch("/api/config/presets", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ name: p.name, libs: p.libs }),
                });
              } catch (_) {}
            }
          }
        }
      } catch (_) {}
    }

    $("btn-preset-job").onclick = () => {
      if (state.jobLibl && state.jobLibl.length) {
        $("inp-libs").value = state.jobLibl.join(", ");
        showToast("Library diisi dari Job *LIBL.");
      }
    };

    $("btn-preset-save").onclick = async () => {
      const libs = ($("inp-libs").value || "").trim();
      if (!libs) {
        showToast("Isi kotak Lib (*LIBL) terlebih dahulu sebelum menyimpan preset.");
        $("inp-libs").focus();
        return;
      }
      const nm = prompt("Masukkan nama Quick Chip Preset (cth: DEV, UAT, PRD):");
      if (!nm || !nm.trim()) return;
      try {
        const r = await apiFetch("/api/config/presets", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name: nm.trim(), libs }),
        });
        if (r.ok && r.data && r.data.ok) {
          renderPresetChips(r.data.presets || []);
          showToast(`Preset '${nm.trim()}' disimpan permanen ke config.json.`);
        } else {
          showToast((r.data && r.data.error) || "Gagal menyimpan preset.");
        }
      } catch (e) {
        showToast(`Gagal menyimpan preset: ${e}`);
      }
    };

    $("preset-chips").addEventListener("click", async (ev) => {
      const del = ev.target.closest("[data-preset-del]");
      if (del) {
        ev.stopPropagation();
        const pid = del.dataset.presetDel;
        try {
          const r = await apiFetch(`/api/config/presets?id=${encodeURIComponent(pid)}`, { method: "DELETE" });
          if (r.ok && r.data && r.data.ok) {
            renderPresetChips(r.data.presets || []);
            showToast("Preset dihapus.");
          }
        } catch (_) {}
        return;
      }
      const chip = ev.target.closest("[data-preset-libs]");
      if (chip) {
        $("inp-libs").value = chip.dataset.presetLibs || "";
        showToast(`Preset diterapkan: ${chip.dataset.presetLibs}`);
      }
    });

    loadLibPresets();

    /* ============================================================
       v8.0 FITUR 5: MODUL RPG DIFF (SIDE-BY-SIDE + EXPORT HTML/TXT)
       ============================================================ */
    const diffState = { lastData: null, hunkRows: [], hunkPos: -1 };

    function syncDiffModeButtons() {
      const noCmt = !!$("chk-diff-nocmt").checked;
      $("btn-diff-mode-raw").classList.toggle("active", !noCmt);
      $("btn-diff-mode-clean").classList.toggle("active", noCmt);
    }

    function updateDiffNavUI() {
      const total = diffState.hunkRows.length;
      $("btn-diff-prev").disabled = (total === 0);
      $("btn-diff-next").disabled = (total === 0);
      $("diff-nav-pos").textContent = total ? `${diffState.hunkPos >= 0 ? diffState.hunkPos + 1 : 0}/${total}` : "0/0";
    }

    function jumpToDiffHunk(nextPos) {
      const total = diffState.hunkRows.length;
      if (!total) return;
      const wrapped = ((nextPos % total) + total) % total;
      diffState.hunkPos = wrapped;
      const body = $("diff-body");
      for (const prevEl of body.querySelectorAll("tr.d-active-hunk")) {
        prevEl.classList.remove("d-active-hunk");
      }
      const targetRow = body.querySelector(`tr[data-diff-row="${diffState.hunkRows[wrapped]}"]`);
      if (targetRow) {
        targetRow.classList.add("d-active-hunk");
        targetRow.scrollIntoView({ behavior: "smooth", block: "center" });
      }
      updateDiffNavUI();
    }

    function renderDiffTable() {
      const d = diffState.lastData;
      const body = $("diff-body");
      syncDiffModeButtons();
      if (!d) return;
      const onlyChg = !!$("chk-diff-onlychg").checked;
      const st = d.stats || {};
      const modeLbl = d.ignore_comments ? "Tanpa Komentar" : "Mentah 100% SEU";
      const ramLbl = d.from_ram ? " · ⚡ RAM" : "";
      $("diff-stats-badge").textContent =
        `${d.label_a} vs ${d.label_b} [${modeLbl}${ramLbl}] — Sama: ${st.equal} · Ubah: ${st.replace} · Tambah: ${st.insert} · Hapus: ${st.delete} (⚡ ${d.elapsed_ms} ms)`;

      const allAnnotated = [];
      let inHunk = false;
      for (const r of (d.rows || [])) {
        let isHunkStart = false;
        if (r.tag !== "equal") {
          if (!inHunk) {
            isHunkStart = true;
            inHunk = true;
          }
        } else {
          inHunk = false;
        }
        allAnnotated.push({ row: r, isHunkStart });
      }

      const items = onlyChg ? allAnnotated.filter(it => it.row.tag !== "equal") : allAnnotated;
      diffState.hunkRows = [];
      diffState.hunkPos = -1;

      if (!items.length) {
        body.innerHTML = `<div style="color:var(--success);padding:28px;text-align:center;">✔ Tidak ada perbedaan kode ditemukan (${d.ignore_comments ? "komentar & remark diabaikan" : "perbandingan 100% mentah SEU"}).</div>`;
        updateDiffNavUI();
        return;
      }

      const trs = items.map((it, ri) => {
        const r = it.row;
        if (it.isHunkStart) {
          diffState.hunkRows.push(ri);
        }
        const safeTag = escHtml(String(r.tag || "").replace(/[^A-Za-z0-9_-]/g, ""));
        return (
          `<tr class="d-${safeTag}" data-diff-row="${ri}">` +
          `<td class="d-seq">${escHtml(r.seq_a)}</td><td>${escHtml(r.code_a)}</td>` +
          `<td class="d-seq">${escHtml(r.seq_b)}</td><td>${escHtml(r.code_b)}</td>` +
          `</tr>`
        );
      }).join("");
      body.innerHTML = `<table class="diff-tbl"><thead><tr><th>SEQ A</th><th>${escHtml(d.label_a)}</th><th>SEQ B</th><th>${escHtml(d.label_b)}</th></tr></thead><tbody>${trs}</tbody></table>`;
      updateDiffNavUI();
    }

    async function runDiffCompare(opts = {}) {
      const forceRefresh = !!opts.forceRefresh;
      const recomputeOnly = !!opts.recomputeOnly;
      if (!state.connected) {
        if (!recomputeOnly) {
          $("login-modal").classList.add("open");
          showToast("Silakan Login AS/400 terlebih dahulu.");
        }
        return;
      }
      const objA = $("diff-obj-a").value.trim();
      const objB = $("diff-obj-b").value.trim();
      if (!objA || !objB) {
        if (!recomputeOnly) showToast("Obj A dan Obj B wajib diisi.");
        return;
      }
      const seq = ++state.reqSeq.diff;
      const btn = $("btn-diff-run");
      const btnRef = $("btn-diff-refresh");
      btn.disabled = true;
      if (btnRef) btnRef.disabled = true;
      if (!recomputeOnly) {
        btn.textContent = forceRefresh ? "Refresh…" : "Membandingkan…";
        $("diff-body").innerHTML = `<div style="color:var(--accent);padding:28px;text-align:center;">⏳ Menarik &amp; membandingkan 2 source di RAM…</div>`;
      }
      try {
        const r = await apiFetch("/api/diff/compare", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            lib_a: $("diff-lib-a").value.trim(),
            obj_a: objA,
            lib_b: $("diff-lib-b").value.trim(),
            obj_b: objB,
            ignore_comments: !!$("chk-diff-nocmt").checked,
            ignore_whitespace: !!$("chk-diff-nows").checked,
            force_refresh: forceRefresh,
            recompute_only: recomputeOnly,
          }),
          abortKey: "diff",
        });
        if (r.aborted || seq !== state.reqSeq.diff) return;
        if (r.ok && r.data && r.data.ok) {
          diffState.lastData = r.data.diff;
          $("btn-diff-exp-html").disabled = false;
          $("btn-diff-exp-txt").disabled = false;
          if (btnRef) btnRef.disabled = false;
          renderDiffTable();
          const mTxt = r.data.diff.ignore_comments ? "Tanpa Komentar" : "Mentah 100% SEU";
          const rTxt = r.data.from_ram ? " · ⚡ RAM (0 query AS/400)" : "";
          showToast(`Diff [${mTxt}] selesai (${r.data.diff.total_changes} baris berbeda${rTxt}).`);
        } else if (recomputeOnly && r.data && r.data.need_fetch) {
          await runDiffCompare({ forceRefresh: false, recomputeOnly: false });
        } else {
          $("diff-body").innerHTML = `<div style="color:var(--danger);padding:28px;text-align:center;">${escHtml((r.data && r.data.error) || "Gagal membandingkan source.")}</div>`;
          showToast((r.data && r.data.error) || "Gagal menjalankan Diff.");
        }
      } catch (e) {
        if (seq === state.reqSeq.diff) {
          $("diff-body").innerHTML = `<div style="color:var(--danger);padding:28px;text-align:center;">Gagal menghubungi server lokal.</div>`;
        }
      } finally {
        if (seq === state.reqSeq.diff) {
          btn.disabled = false;
          btn.textContent = "⚖ Bandingkan";
          if (btnRef) btnRef.disabled = !diffState.lastData;
        }
      }
    }

    $("btn-diff").onclick = () => {
      const frontLibs = ($("inp-libs").value || "").trim();
      const frontObj = ($("inp-obj").value || "").trim();
      if (frontLibs && !$("diff-lib-a").value.trim()) $("diff-lib-a").value = frontLibs;
      if (frontObj && !$("diff-obj-a").value.trim()) $("diff-obj-a").value = frontObj;
      if (frontObj && !$("diff-obj-b").value.trim()) $("diff-obj-b").value = frontObj;
      syncDiffModeButtons();
      $("diff-modal").classList.add("open");
    };
    $("btn-diff-close").onclick = () => $("diff-modal").classList.remove("open");
    $("btn-diff-close-top").onclick = () => $("diff-modal").classList.remove("open");
    $("chk-diff-onlychg").addEventListener("change", renderDiffTable);
    $("btn-diff-prev").onclick = () => jumpToDiffHunk((diffState.hunkPos <= 0 ? diffState.hunkRows.length : diffState.hunkPos) - 1);
    $("btn-diff-next").onclick = () => jumpToDiffHunk(diffState.hunkPos + 1);
    $("btn-diff-mode-raw").onclick = () => {
      $("chk-diff-nocmt").checked = false;
      syncDiffModeButtons();
      if (diffState.lastData) runDiffCompare({ recomputeOnly: true });
    };
    $("btn-diff-mode-clean").onclick = () => {
      $("chk-diff-nocmt").checked = true;
      syncDiffModeButtons();
      if (diffState.lastData) runDiffCompare({ recomputeOnly: true });
    };
    $("chk-diff-nows").addEventListener("change", () => {
      if (diffState.lastData) runDiffCompare({ recomputeOnly: true });
    });
    $("btn-diff-refresh").onclick = () => runDiffCompare({ forceRefresh: true });
    $("diff-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      runDiffCompare({ forceRefresh: false });
    });

    async function downloadDiffExport(fmt) {
      try {
        const r = await apiFetch(`/api/diff/export/${fmt}`);
        if (!r.ok) { showToast("Belum ada hasil RPG Diff untuk diekspor."); return; }
        const blob = await r.res.blob();
        const disp = r.res.headers.get("content-disposition") || "";
        const m = disp.match(/filename="([^"]+)"/);
        const fname = m ? m[1] : `rpg_diff.${fmt}`;
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = fname;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        showToast(`Berhasil mengunduh ${fname}`);
      } catch (e) {
        showToast(`Gagal mengunduh diff: ${e}`);
      }
    }
    $("btn-diff-exp-html").onclick = () => downloadDiffExport("html");
    $("btn-diff-exp-txt").onclick = () => downloadDiffExport("txt");

    if (IS_LOCAL_HOST) {
      $("btn-shutdown").onclick = async () => {
        if (!confirm("Tutup SELURUH koneksi AS/400 dari semua klien, bersihkan RAM, dan matikan server?")) return;
        stopRelSyncPolling();
        try {
          await apiFetch("/api/shutdown", { method: "POST" });
        } catch (_) {}
        document.body.innerHTML = `
          <div style="display:flex;flex-direction:column;align-items:center;justify-content:center;height:100vh;font-family:Segoe UI,sans-serif;background:#0f141c;color:#e2e8f0;gap:10px;text-align:center;padding:20px;">
            <h2 style="color:#38bdf8;">Server Telah Dimatikan Dengan Bersih</h2>
            <p style="color:#94a3b8;">Seluruh sesi klien, cache source di RAM, dan koneksi ODBC AS/400 telah ditutup.</p>
            <p style="color:#64748b;font-size:12px;">Tab browser ini aman untuk ditutup. — __APP_COPYRIGHT__</p>
          </div>
        `;
      };
    }

    $("btn-history").onclick = (ev) => {
      ev.stopPropagation();
      const menu = $("history-menu");
      if (menu.classList.contains("open")) {
        menu.classList.remove("open");
      } else {
        renderObjHistoryMenu();
        menu.classList.add("open");
      }
    };
    $("history-menu").addEventListener("click", async (ev) => {
      const ramClr = ev.target.closest("[data-ram-clear]");
      if (ramClr) {
        state.progMemCache.clear();
        state.activeCacheKey = "";
        updateRamCacheBadge();
        try { await apiFetch("/api/cache/clear", { method: "POST" }); } catch (_) {}
        renderObjHistoryMenu();
        showToast("RAM Cache source sesi ini dibersihkan.");
        return;
      }
      const ramIt = ev.target.closest("[data-ram-obj]");
      if (ramIt) {
        const rObj = ramIt.dataset.ramObj || "";
        const rLibs = ramIt.dataset.ramLibs || "";
        $("history-menu").classList.remove("open");
        if (state.connected && rObj) {
          const curLibs = ($("inp-libs").value || "").trim();
          const curObj = ($("inp-obj").value || "").trim();
          const curProg = (state.payload && state.payload.meta && state.payload.meta.program) || curObj;
          const curSrcf = ($("inp-srcf") && $("inp-srcf").value || "").trim().toUpperCase();
          const snap = (curProg && normalizeObjKey(curObj) !== normalizeObjKey(rObj)) ? {
            libs: curLibs, obj: curObj || curProg, srcf: curSrcf, program: curProg,
            lineIdx: state.selectedLineIdx,
            seq: (state.selectedLineIdx >= 0 && state.payload && state.payload.lines[state.selectedLineIdx])
              ? state.payload.lines[state.selectedLineIdx].seq : "",
          } : null;
          await executeAnalyze(rLibs, rObj, snap, -1, false, "");
        }
        return;
      }
      const clr = ev.target.closest("[data-hist-clear]");
      if (clr) {
        try { localStorage.removeItem(HIST_STORAGE_KEY); } catch (_) {}
        renderObjHistoryMenu();
        return;
      }
      const it = ev.target.closest("[data-hist-obj]");
      if (!it) return;
      $("inp-obj").value = it.dataset.histObj || "";
      if (it.dataset.histLibs) $("inp-libs").value = it.dataset.histLibs;
      $("history-menu").classList.remove("open");
      if (state.connected) {
        $("analyze-form").dispatchEvent(new Event("submit", { cancelable: true, bubbles: true }));
      }
    });
    document.addEventListener("click", (ev) => {
      if (!ev.target.closest(".obj-wrap")) {
        $("history-menu").classList.remove("open");
      }
    });

    initOnlineSession();
  } else {
    for (const el of document.querySelectorAll(".online-only")) {
      el.classList.add("offline-hidden");
    }
    const pill = $("conn-pill");
    pill.classList.add("offline-view");
    $("conn-text").textContent = "Offline Standalone Viewer";
    $("footer-status").textContent = "Offline Snapshot · Tanpa Koneksi AS/400";
    if (EMBEDDED_PAYLOAD) {
      loadPayload(EMBEDDED_PAYLOAD);
    }
  }
})();
