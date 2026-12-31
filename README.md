<div align="center">

# AS/400 RPG Flow Reader

### Understand Thousands of Lines of Legacy IBM i / AS/400 Code in Seconds — Not Hours.

**Free • 100% Read-Only • Portable Windows `.exe` • Multi-User LAN • RPG III / RPG IV / Hybrid / Full-Free / SQLRPGLE / CL**

[![Download Portable EXE](https://img.shields.io/badge/Download%20Free-AS400__RPG__Flow__v1.0.exe-2563EB?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/releases/latest/download/AS400_RPG_Flow_v1.0.exe)
[![All Releases](https://img.shields.io/badge/GitHub%20Releases-v1.0.0-16A34A?style=for-the-badge&logo=github&logoColor=white)](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/releases)
[![Build Status](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/actions/workflows/build-release.yml/badge.svg)](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/actions/workflows/build-release.yml)

<br/>

![From Green-Screen Stress to Effortless Clarity](docs/illustrations/hero_before_after.jpg)

*Left: struggling through thousands of rigid fixed-format lines, dead comments, and tangled subroutines on a retro green-screen. Right: clean active logic, auto-generated flowcharts, and instant impact analysis in a modern browser.*

</div>

---

## Sound Familiar?

- You need to **investigate a production bug** or **modify a legacy program**, only to open a **5,000–15,000 line** RPG Fixed-Format / Hybrid source full of stale comments, dead subroutines, and unused variables.
- You have to trace execution **end-to-end** (*Caller CL → Main RPG → Sub-programs → Physical Files → Logical Files*) manually inside SEU—slow, exhausting, and easy to miss something critical.
- Before changing a table/PF, you wonder: *"Which programs will break? Which Logical Files have Key Fields or Select/Omit rules on it? Are there dynamic `CALL`s hidden inside variables?"*
- Comparing `PRD` vs `DEV` source takes forever because hundreds of comment-only lines obscure real logic changes, and **Code Review** for dead code is tedious.

**No more green-screen headaches.**
**AS/400 RPG Flow Reader** is a **free** tool that turns hours of painful IBM i / AS/400 code investigation into **seconds of clarity**.

---

## End-to-End Investigation in One Workspace

<div align="center">

![End-to-End Investigation Pipeline](docs/illustrations/end_to_end_investigation.jpg)

</div>

Enter a Library List and Program Object (or PF/LF), and the app automatically maps out the entire logic and dependency chain:

| Daily Developer Challenge | How AS/400 RPG Flow Reader Solves It |
| :--- | :--- |
| **Reading legacy programs fast** | Strips blank lines, dead comments, and unreachable blocks into a crisp **Clean Flow**, and generates **Flow Diagrams** (Process Flow, Call Graph, Flowchart → Mermaid & Draw.io). |
| **Investigating before modifying or fixing bugs** | Traces **end-to-end** with **CALL Drill-Down**, **Impact Matrix (CRUD/CALL/DTAARA)**, **1–10 Level Impact Tree**, **LF Relations (Keys & Select/Omit)**, and **`*VARIABLE` Tracer**. |
| **Code Review & Quality Audits** | Automatically flags **Unreachable Code**, **Unused Subroutines/Procedures**, **Unused Variables/DS/Files**, and **Write-Only Variables** in **Audit / Marked View**. |
| **Comparing Source Across Environments** | **Side-by-Side Diff** (`100% Raw SEU` or `Ignore Comments`) with hunk jump navigation (`▲ Prev` / `▼ Next`) and HTML/TXT report exports. |
| **Inspecting Complex Data Structures** | Calculates exact byte offsets (`START`–`END`), detects **GAP / OVERLAP** issues, and generates ready-to-use **JSON Payloads** without compiling. |
| **Zero Risk in Production** | **100% Read-Only & Pure-RAM** — never modifies any object on your IBM i server. |

---

## Complete Feature Showcase

### 1. Clean Flow Viewer, Outline Navigator & End-to-End Drill-Down

Turn massive RPG III, RPG IV Fixed-Format, Hybrid, Full-Free (`**FREE`), SQLRPGLE, and CL/CLLE sources into an effortless reading experience:
- **Clean Flow View**: removes blank lines, dead comments, and unreachable blocks so you focus purely on active business logic.
- **Outline & Navigator**: instant line statistics, *Unused Declarations*, *Warnings*, and clickable `BEGSR` & `DCL-PROC` lists (active or dead).
- **Block Inspector & Where-Used**: double-click any variable to see every *Read/Write* location, or click any `CALL`/`CALLP`/`EXTPGM` target to **Drill-Down** directly into the called program (with a `← Back` button).
- **Built for Comfort**: block folding, **Focus Mode**, fast search (`Ctrl+F` Jump or Filter), font zoom (`A-`/`A+`), **Dark / Light** theme, and standalone **Offline Viewer (`.HTML`)** export.

![Clean Flow Viewer](docs/screenshots/01_clean_flow_viewer.png)

---

### 2. Audit / Marked View — Automated Dead-Code & Unused Detection

Make **Code Review** and legacy cleanup fast, objective, and thorough:
- Clearly highlights **Unreachable Code** (after `RETURN` / `LEAVESR` / `GOTO`), **Unused Subroutines / Procedures**, **Static-False Branches**, **Unused Variables / DS**, **Write-Only Variables**, and **Unused / Unverified Files**.
- Understands modern and legacy RPG alike: `FOR-EACH`, `ON-EXIT`, `LEAVESR`, `DATA-INTO` / `DATA-GEN`, `DTAARA` (`IN`/`OUT`), `EXEC SQL` (including CTEs & 3-level host variables), and 5-char RPG III opcodes.
- Export results as `Marked Audit (.TXT)` or `Clean Flow (.TXT)`.

![Audit / Marked View](docs/screenshots/02_audit_marked_view.png)

---

### 3. Program Impact Matrix — Database CRUD, External CALL, DTAARA & SRVPGM

Before changing a single line, inspect every external dependency in 3 clean tabs:
- **Database / File CRUD**: combines RPG I/O (`CHAIN`, `READ`, `WRITE`, `UPDATE`, `DELETE`), `DSPPGMREF`, and `EXEC SQL` with operation badges (`READ`, `WRITE`, `UPDATE`, `DELETE`) and clickable **SEQ** chips to jump straight to the source line.
- **External Program CALL**: lists all `CALL`, `CALLP`, `EXTPGM`, `EXEC SQL CALL`, and dynamic variable calls.
- **DTAARA & SRVPGM**: tracks Data Area and Service Program references.
- One-click **Export Excel (`.XLSX`)** for technical specs or change requests.

![Program Impact Matrix](docs/screenshots/03_impact_matrix.png)

---

### 4. Auto-Generated Flow Diagrams — Process Flow, Call Graph, Mermaid & Draw.io

Stop drawing flowcharts by hand — generate them directly from your RPG/CL source:
- **Process Flow (Start → Stop)**: visualizes the execution spine with I/O and CALL badges, featuring **Full Spine (+ I/O)** and **Super Compact** modes with level-by-level expand/collapse.
- **Program Call Graph** & **Flowchart per SR / Proc**: inspect routine relationships or detailed branch logic.
- **Ready for Documentation**: copy **Mermaid (`.mmd`)** code, download **Process Flow (`.TXT`)**, or export a **Draw.io (`.DRAWIO`)** file with smart **column-wrapping layout** ready for diagrams.net.

![Flow Diagram Modal](docs/screenshots/04_flow_diagram.png)

**Sample Generated `.drawio` Flowchart (Opened in Draw.io / diagrams.net):**
Full end-to-end flow with *START → EXSR → `IF` Decision Diamonds (Yes/No) → Database I/O & `EXEC SQL` → External `CALL` → Auto Column-Wrap → `RETURN` / `STOP`*:

![Generated Draw.io Flowchart](docs/screenshots/04b_drawio_flowchart_output.png)

---

### 5. DS Spec Reader — Byte Offsets, Gap/Overlap Check & JSON Payload

Decode complex RPG Data Structures effortlessly — ideal for APIs, Gateways, and fixed-length payloads:
- Accurately resolves `SAMEPOS`, `OVERLAY`, `EXTNAME`, nested `LIKEDS`, `DIM`, `OCCURS`, `PREFIX`, and on-demand PF/LF column definitions via `QSYS2.SYSCOLUMNS` + `DSPFFD`.
- **Automatic Position Integrity Check**: immediately flags any **GAP** or **OVERLAP** across fields.
- **JSON Payload Generator**: converts any DS into a clean JSON sample payload.
- Supports loading multiple programs at once and exporting to **Excel (`.XLSX`)**, **`.CSV`**, **`.TXT`**, and **`.JSON`**.

![DS Spec Reader](docs/screenshots/05_ds_spec_reader.png)

---

### 6. Object Relations — LF Relations (Key Fields & Select/Omit)

When investigating a Physical File (PF) or Logical File (LF), inspect every derived Logical File in one place:
- Lists all related LFs with **`UNIQUE`** badges, **Key Field(s)** (*Ascending/Descending*, position, data type, length, and column description).
- Displays **Select / Omit** rules (`SELECT` / `OMIT` with comparison operators and values) fetched read-only via `DSPFD *ACCPTH` + `*SELECT`.
- Includes **Copy Text Report** and exports directly to **Excel (`.XLSX`)**, **`.CSV`**, and **`.TXT`**.

![Object Relations — LF Relations](docs/screenshots/06_relasi_lf_keys.png)

---

### 7. Object Relations — Multi-Level Impact Tree (1–10 Levels) & `*VARIABLE` Tracer

Map out the full cross-library impact chain before modifying objects or hunting down bugs:
- **Downstream (Callee) & Upstream (Where-Used)**: see what a program calls and which programs use a PF/LF in milliseconds via local SQLite WAL cache.
- **Multi-Level Impact Tree (1–10 Levels)**: trace dependencies up to 10 levels deep (Downstream or Upstream) with built-in **Cycle Guard** and a per-hop detail table.
- **Trace `*VARIABLE`**: uncover dynamic program calls (`CALL wPgm` / `CALL PGM(&PGM)`) across RPG and CL sources.
- **Smart Delta Sync**: only syncs changed objects from IBM i, keeping host load minimal and protecting restricted-authority users.

![Object Relations — Impact Tree](docs/screenshots/07_relasi_impact_tree.png)

---

### 8. Side-by-Side RPG / CL Diff — Fast & Precise Source Comparison

Compare two source versions (e.g. `PRDLIB` vs `DEVLIB`, or `LIB/SRCF(MBR)`) side by side:
- **100% Raw (SEU)** vs **Ignore Comments**: filter out comment noise and cols 1–5 modification marks to focus on real logic changes.
- **Ignore Whitespace**, **Changed Only** filter, and instant **`▲ Prev` / `▼ Next`** change-hunk navigation.
- Export color-coded **HTML Reports (`.HTML`)** and **Unified Diffs (`.TXT`)**.

![Side-by-Side RPG Diff](docs/screenshots/08_side_by_side_diff.png)

---

## One Server PC for Your Entire Team — Safe & Effortless

<div align="center">

![Team LAN Collaboration](docs/illustrations/team_collaboration_lan.jpg)

</div>

- **Run on One PC, Access from Any Browser on Your LAN**: teammates don't need Python or ODBC drivers installed on their machines—just open the shared URL.
- **Isolated & Secure Sessions**: each user logs in with their own AS/400 credentials; sessions are IP-bound with idle auto-logout and `F5` refresh persistence.
- **Optional Shared RAM Cache**: let teammates reload already-analyzed programs instantaneously with 0 extra AS/400 queries.
- **3-Layer Source Reader + Direct Member Mode**: automatically locates source via object metadata, prioritized source PFs, or direct `LIB/SRCF(MBR)` syntax.

---

## Get Started in 30 Seconds

### Option 1: Download Portable Windows `.exe` (Recommended — No Python Required)

1. Download the standalone portable executable:
   👉 **[Download AS400_RPG_Flow_v1.0.exe](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/releases/latest/download/AS400_RPG_Flow_v1.0.exe)**
2. Ensure **IBM i Access Client Solutions (64-bit ODBC Driver)** is installed on the Windows PC/server.
3. Double-click `AS400_RPG_Flow_v1.0.exe`, pick your port and Local/LAN mode, and your browser opens automatically.

### Option 2: Run from Source (Python 3.10+)

```bash
# 1. Install the only external dependency (pyodbc)
pip install -r requirements.txt

# 2. (Optional) Copy sample library presets
cp config.example.json config.json

# 3. Launch the application
python main.py
```

#### CLI Options

| Flag | Description |
| :--- | :--- |
| `--port <0..65535>` | HTTP server port (default `8080`). |
| `--local-only` | Bind to `127.0.0.1` only (private mode). |
| `--lan` | Bind to `0.0.0.0` (Multi-User LAN mode). |
| `--idle-timeout <minutes>` | Idle auto-logout timeout in minutes (default `20`). |
| `--shared-cache` / `--no-shared-cache` | Enable / disable Shared Server RAM Cache for LAN teams. |
| `--no-dialog` | Skip the GUI launcher dialog and use `config.json` / CLI flags. |
| `--no-browser` | Do not open a browser tab automatically. |
| `--test` | Run all 81 automated offline unit tests. |

Example headless LAN server startup on port `8090`:
```bash
python main.py --lan --port 8090 --shared-cache --no-dialog --no-browser
```

---

## Modular Project Structure

Cleanly organized using **Pure Python Stdlib + `pyodbc`** and separated web assets:

```text
AS400-RPG-Flow-Reader/
├── .github/workflows/
│   └── build-release.yml       # Automated Test & Portable Windows EXE Release CI
├── docs/
│   ├── illustrations/          # Product storytelling illustrations
│   └── screenshots/            # Live UI & Draw.io output captures
├── rpg_flow_reader/            # Core Python Package
│   ├── analyzer/               # RPG III/IV/Hybrid/Full-Free & CL Static Analyzer
│   │   ├── helpers.py
│   │   └── engine.py
│   ├── web/                    # Separated SPA Frontend Assets
│   │   ├── index.html
│   │   ├── styles.css
│   │   └── app.js
│   ├── config.py               # Configuration, library presets, logger & launcher
│   ├── utils.py                # IBM i identifier validation & SEU sanitization
│   ├── session.py              # Multi-user session manager & LRU RAM caches
│   ├── ibmi_odbc.py            # ODBC connector & 3-layer source reader
│   ├── ds_parser.py            # Data Structure Spec Reader & JSON/Excel exporters
│   ├── exporters.py            # Pure-Stdlib Excel, Mermaid & Draw.io exporters
│   ├── relasi.py               # SQLite Relations Cache, PF->LF Keys & Impact Tree
│   ├── diff_engine.py          # Side-by-Side Diff Engine & HTML/TXT exporter
│   ├── web_ui.py               # SPA template assembler & Offline HTML renderer
│   └── server.py               # Multi-User LAN HTTP Server & REST API
├── tests/
│   └── test_suite.py           # 81 automated unit & integration tests
├── main.py                     # Main entry point
├── config.example.json         # Sample configuration
└── requirements.txt            # Minimal dependency (pyodbc)
```

---

## Build Portable `.exe` & Run Tests

```bash
# Run syntax validation & 81 offline unit tests
python -m compileall -q rpg_flow_reader tests main.py
node --check rpg_flow_reader/web/app.js
python main.py --test
```

```powershell
# Build single-file portable Windows .exe via PyInstaller
pip install -r requirements.txt pyinstaller
pyinstaller --clean --noconfirm --onefile --noconsole `
  --name "AS400_RPG_Flow_v1.0" `
  --add-data "rpg_flow_reader/web;rpg_flow_reader/web" `
  main.py
```

---

<div align="center">

**Built to help IBM i / AS/400 developers work faster, calmer, and with complete confidence.**

### Created by **Hendrawan** · Copyright © Hendrawan 2026. All rights reserved.

</div>
