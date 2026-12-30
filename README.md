<div align="center">

# AS/400 RPG Flow Reader (v9.0)

**Platform Web Multi-User LAN untuk Analisis Alur Kode RPG III / RPG IV / Hybrid / Full-Free / CL, Audit Dead-Code, Data Structure Spec Reader, Relasi Objek SQLite (PF→LF & Impact Tree), Flow Diagram, dan Side-by-Side Diff — 100% Read-Only & Pure-RAM.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib%20%2B%20pyodbc-0EA5E9?style=for-the-badge)](requirements.txt)
[![Tests](https://img.shields.io/badge/Unit%20Tests-80%2F80%20Passing-16A34A?style=for-the-badge)](tests/test_suite.py)
[![IBM i](https://img.shields.io/badge/Platform-IBM%20i%20%2F%20AS%2F400-1E3A8A?style=for-the-badge)](#persyaratan-sistem)
[![Build Windows EXE](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/actions/workflows/build-release.yml/badge.svg)](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/actions/workflows/build-release.yml)

<br/>

### Download Portable Windows `.exe` (Langsung Pakai, Tanpa Install Python)

[![Download AS400_RPG_Flow_v9.0.exe](https://img.shields.io/badge/Download%20Portable%20EXE-AS400__RPG__Flow__v9.0.exe-2563EB?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/releases/latest/download/AS400_RPG_Flow_v9.0.exe)
[![All Releases](https://img.shields.io/badge/GitHub%20Releases-Lihat%20Semua%20Rilis-334155?style=for-the-badge&logo=github&logoColor=white)](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/releases)

> **Catatan:** File `.exe` portable di atas dikompilasi otomatis melalui GitHub Actions (`windows-latest` + PyInstaller `--onefile --noconsole`) dari source code repository ini. Pastikan driver **IBM i Access Client Solutions (ODBC Driver 64-bit)** sudah terpasang di PC/server Windows.

</div>

---

## Daftar Isi

1. [Keunggulan Utama](#keunggulan-utama)
2. [Penjelasan Lengkap & Capture Semua Fitur](#penjelasan-lengkap--capture-semua-fitur)
   - [1. Clean Flow Viewer, Outline Navigator & Block Inspector](#1-clean-flow-viewer-outline-navigator--block-inspector)
   - [2. Audit / Marked View (Dead-Code & Unused Symbol Detector)](#2-audit--marked-view-dead-code--unused-symbol-detector)
   - [3. Matriks Dampak Program (CRUD, External CALL, DTAARA & SRVPGM)](#3-matriks-dampak-program-crud-external-call-dtaara--srvpgm)
   - [4. Flow Diagram Interaktif (Alur Proses, Call Graph, Mermaid & Draw.io)](#4-flow-diagram-interaktif-alur-proses-call-graph-mermaid--drawio)
   - [5. Spek DS Reader (Offset/Byte Calculator & JSON Payload Preview)](#5-spek-ds-reader-offsetbyte-calculator--json-payload-preview)
   - [6. Relasi Objek — Tab LF Relasi (Key Fields & Select/Omit)](#6-relasi-objek--tab-lf-relasi-key-fields--selectomit)
   - [7. Relasi Objek — Multi-Level Impact Tree (1–10 Level) & SQLite Delta Cache](#7-relasi-objek--multi-level-impact-tree-110-level--sqlite-delta-cache)
   - [8. RPG / CL Side-by-Side Diff (SEU Mentah vs Abaikan Komentar)](#8-rpg--cl-side-by-side-diff-seu-mentah-vs-abaikan-komentar)
   - [9. Multi-User LAN, Keamanan Sesi & Pembacaan Source 3-Layer](#9-multi-user-lan-keamanan-sesi--pembacaan-source-3-layer)
3. [Arsitektur Modular Proyek](#arsitektur-modular-proyek)
4. [Persyaratan Sistem](#persyaratan-sistem)
5. [Cara Menjalankan](#cara-menjalankan)
6. [Opsi CLI & Konfigurasi](#opsi-cli--konfigurasi)
7. [Build Portable `.exe` Secara Lokal](#build-portable-exe-secara-lokal)
8. [Pengujian Otomatis (80 Unit Test)](#pengujian-otomatis-80-unit-test)
9. [Ringkasan Perbaikan & Penyempurnaan Terbaru](#ringkasan-perbaikan--penyempurnaan-terbaru)

---

## Keunggulan Utama

| Aspek | Keunggulan |
| :--- | :--- |
| **100% Read-Only & Pure-RAM** | Tidak pernah mengubah objek di IBM i. Source code, copybook, metadata, dan hasil analisis diproses sepenuhnya di RAM (hanya cache relasi objek lokal yang disimpan di SQLite WAL). |
| **Dukungan Dialek Lengkap** | Mendukung **RPG III (5-char opcodes)**, **RPG IV Fixed-Format**, **Hybrid (tanpa `**FREE` & atribut warna SEU)**, **Full-Free (`**FREE`)**, **SQLRPGLE (`EXEC SQL`)**, serta **CL / CLLE**. |
| **Multi-User LAN Siap Pakai** | Satu PC/laptop server dapat diakses seluruh tim via browser LAN (`0.0.0.0:8080`) dengan sesi terisolasi per klien (IP-bound token + cookie `RPGFLOW_SID` agar `F5` tetap login), kompresi `gzip`, serta opsi **Shared Server RAM Cache**. |
| **Zero External Bloats** | 100% **Pure Python Stdlib + `pyodbc`** (bahkan generator Excel `.xlsx`, Draw.io `.drawio`, Mermaid `.mmd`, dan Offline HTML Viewer dibangun murni tanpa library pihak ketiga). |
| **Super Cepat pada Source Besar** | Teruji pada file RPGLE **15.000+ baris** (~1.25 detik analisis penuh), dilengkapi **3-Layer Source Reader**, pre-check `QSYS2.OBJECT_STATISTICS`, dan mode baca langsung `LIB/SRCF(MBR)`. |
| **Portable `.exe` & Modular** | Struktur paket Python & aset web modular (`rpg_flow_reader/`), namun tetap dapat dikompilasi menjadi **1 file `.exe` portable** via PyInstaller tanpa konsol. |

---

## Penjelasan Lengkap & Capture Semua Fitur

### 1. Clean Flow Viewer, Outline Navigator & Block Inspector

Menampilkan alur kode aktif secara bersih (baris kosong, komentar mati, dan blok tak terjangkau dapat disaring), dilengkapi:
- **Outline & Navigator Panel** di sisi kiri: statistik total baris, baris aktif, baris dihapus otomatis, daftar *Unused Declarations*, *Warnings* (`CEK MANUAL`, `WRITE-ONLY`), serta daftar seluruh Subroutine (`BEGSR`) dan Procedure (`DCL-PROC`) dengan status aktif/mati.
- **Interactive Code Viewer**: syntax highlighting RPG/CL, folding blok per subroutine/control flow, mode **Fokus Blok**, toggle **Sembunyikan Unused**, toggle **Sembunyikan H/F/D**, pencarian instan (`Ctrl+F` mode *Loncat* atau *Filter*), serta pengaturan ukuran font (`A-` / `A+`) dan tema **Dark / Light**.
- **Block Inspector & Where-Used Panel** di sisi kanan: klik ganda variabel untuk melihat seluruh lokasi *Read/Write*, atau klik nama program pada `CALL`/`CALLP`/`EXTPGM` untuk **Drill-Down** langsung ke source program yang dipanggil (lengkap dengan tombol `← Kembali`).
- **Export Lengkap**: unduh hasil sebagai `Clean Flow (.TXT)`, `Marked Audit (.TXT)`, `Dampak Excel (.XLSX)`, maupun **`Viewer Offline (.HTML)`** mandiri yang dapat dibuka tanpa koneksi AS/400.

![Clean Flow Viewer](docs/screenshots/01_clean_flow_viewer.png)

---

### 2. Audit / Marked View (Dead-Code & Unused Symbol Detector)

Mesin analisis 4-Pass + Pass-3B menandai setiap baris mati dan deklarasi tidak terpakai secara transparan:
- Mendeteksi **Unreachable Code** (kode setelah `RETURN` / `LEAVESR` / `GOTO` tanpa `TAG`), **Unused Subroutine / Procedure**, **Static-False Branches**, **Unused Variables / DS**, **Write-Only Variables**, serta **Unverified / Unused Files**.
- Mendukung pola modern IBM i: `FOR-EACH`, `ON-EXIT`, `LEAVESR`, `DATA-INTO` / `DATA-GEN` (`%PARSER` / `%GEN`), `DCL-C` untuk `EXTPGM`, `DTAARA` (`IN`/`OUT`), serta `EXEC SQL` (termasuk host variable bertingkat 3 dan pengabaian alias CTE `WITH ... AS`).
- Dilengkapi tombol **Sembunyikan Tag Hapus** untuk inspeksi cepat saat code review atau audit kepatuhan.

![Audit / Marked View](docs/screenshots/02_audit_marked_view.png)

---

### 3. Matriks Dampak Program (CRUD, External CALL, DTAARA & SRVPGM)

Merangkum seluruh dependensi eksternal satu program ke dalam 3 tab terstruktur:
- **Database / File CRUD**: menggabungkan operasi RPG I/O (`CHAIN`, `READ`, `SETLL`, `WRITE`, `UPDATE`, `DELETE`, `EXCPT`), `DSPPGMREF`, dan `EXEC SQL` (`SELECT`/`INSERT`/`UPDATE`/`DELETE`) lengkap dengan badge operasi (`READ`, `WRITE`, `UPDATE`, `DELETE`) dan tombol nomor **SEQ** yang langsung melompat ke baris terkait.
- **External Program CALL**: mendeteksi `CALL`, `CALLP`, `EXTPGM`, `EXEC SQL CALL`, termasuk panggilan dinamis berbasis variabel.
- **DTAARA & SRVPGM**: melacak referensi Data Area dan Service Program.
- **Export Excel (`.XLSX`)**: satu klik untuk mengunduh laporan multi-sheet dengan proteksi *CSV/Excel formula injection*.

![Matriks Dampak Program](docs/screenshots/03_impact_matrix.png)

---

### 4. Flow Diagram Interaktif (Alur Proses, Call Graph, Mermaid & Draw.io)

Memvisualisasikan alur eksekusi program dari `START` hingga `STOP` secara otomatis:
- **Alur Proses (Start → Stop)**: pilihan tampilan **Flow Besar (Spine + I/O)** dan **Super Ringkas**, kontrol kedalaman level (`−` / `+`), serta tombol `Buka Semua` / `Lipat`.
- **Call Graph Program**: peta hubungan antar mainline, subroutine, procedure, dan external call.
- **Flowchart per SR / Proc**: diagram alur detail untuk subroutine atau procedure tertentu.
- **Export Fleksibel**:
  - **Salin Mermaid (`.mmd`)** dengan sanitasi label aman.
  - **Alur Proses (`.TXT`)** untuk dokumentasi teks cepat.
  - **File Draw.io (`.DRAWIO`)** siap edit di diagrams.net dengan algoritma **column-wrapping anti-mengular** sehingga diagram program besar tetap proporsional dan rapi.

![Flow Diagram Interaktif](docs/screenshots/04_flow_diagram.png)

---

### 5. Spek DS Reader (Offset/Byte Calculator & JSON Payload Preview)

Membaca dan menghitung layout memori Data Structure RPG secara akurat tanpa harus mengompilasi program:
- Mendukung `SAMEPOS`, `OVERLAY`, `EXTNAME('LIB/PF':'FMT')`, `LIKEDS(parent.child)` bertingkat, `DIM(const)`, `OCCURS`, `PREFIX`, tipe `CHAR`, `PACKED`, `ZONED`, `BIN`/`INT`, `UCS2`, serta resolusi kolom PF/LF on-demand via `QSYS2.SYSCOLUMNS` + fallback `DSPFFD`.
- **Pemeriksa Integritas Posisi Otomatis**: mendeteksi dan melaporkan **GAP** maupun **OVERLAP** antar field beserta rentang byte (`START`–`END`).
- **JSON Payload Preview**: mengubah struktur DS menjadi contoh JSON siap pakai untuk integrasi API / Gateway.
- **Multi-Program & Multi-Export**: dapat memuat DS dari beberapa program sekaligus lalu mengekspor ke **`.TXT`**, **`.JSON`**, **Excel (`.XLSX`)**, maupun **`.CSV`**.

![Spek DS Reader](docs/screenshots/05_ds_spec_reader.png)

---

### 6. Relasi Objek — Tab LF Relasi (Key Fields & Select/Omit)

Ketika menganalisis Physical File (PF) atau Logical File (LF), tab dinamis **LF Relasi** menampilkan seluruh daftar LF turunan secara berurutan:
- Menampilkan badge **`UNIQUE`**, daftar **Key Field(s)** lengkap dengan urutan (`Ascending` / `Descending`), posisi key (`Pos`), tipe data, panjang field, serta deskripsi kolom.
- Menampilkan aturan **Select / Omit** (`SELECT` / `OMIT` beserta operator perbandingan dan nilainya) hasil baca read-only `DSPFD *ACCPTH` + `*SELECT` secara *lazy-load* (`/api/rel/lf-keys`).
- Dilengkapi tombol **Salin Report Teks** serta ikut terekspor ke sheet **`LF Relasi`** pada Excel `.XLSX`, `.CSV`, dan `.TXT`.

![Relasi Objek — LF Relasi](docs/screenshots/06_relasi_lf_keys.png)

---

### 7. Relasi Objek — Multi-Level Impact Tree (1–10 Level) & SQLite Delta Cache

Mesin analisis dampak lintas-library berbasis **SQLite WAL Cache (`relasi_cache.db`)** berkecepatan milidetik (0 query AS/400 saat pencarian):
- **Callee / Downstream & Caller / Where-Used**: melacak siapa memanggil apa dan file mana yang terdampak (termasuk PF→LF melalui `DSPDBR`).
- **Trace `*VARIABLE`**: melacak panggilan program dinamis berbasis variabel (`CALL wPgm` / `CALL PGM(&PGM)`) dari source RPG maupun CL hingga 4 layer.
- **Multi-Level Impact Tree (1–10 Level)**: membangun pohon dampak *Downstream* maupun *Upstream* hingga 10 level lengkap dengan **Cycle Guard** (anti-rekursi tak hingga) dan tabel detail relasi per hop.
- **Delta Sync & Validasi Cerdas**: pre-check 1-baris terhadap AS/400 untuk melewati library yang tidak berubah, *Delta Upsert* hanya untuk objek berubah, serta proteksi **`DELTA_AUTH_SAFE`** agar user dengan otoritas terbatas tidak menghapus data cache tim.

![Relasi Objek — Multi-Level Impact Tree](docs/screenshots/07_relasi_impact_tree.png)

---

### 8. RPG / CL Side-by-Side Diff (SEU Mentah vs Abaikan Komentar)

Membandingkan dua versi source program (misalnya `PRDLIB` vs `DEVLIB`, atau dua member berbeda `LIB/SRCF(MBR)`) secara berdampingan:
- **Mode Mentah 100% (SEU)** vs **Mode Abaikan Komentar** (mengabaikan perbedaan komentar `*`, `//`, `/* ... */`, serta blok `**CTDATA` secara presisi).
- Opsi **Abaika Spasi** dan **Hanya Berbeda** untuk fokus pada perubahan logika bisnis.
- **Navigasi Hunk (`▲ Beda` / `▼ Beda`)** dan recompute instan dari RAM cache (0 query AS/400 saat mengganti mode).
- **Export Report HTML (`.HTML`)** berwarna dan **Unified Diff (`.TXT`)**.

![Side-by-Side RPG Diff](docs/screenshots/08_side_by_side_diff.png)

---

### 9. Multi-User LAN, Keamanan Sesi & Pembacaan Source 3-Layer

- **Isolasi Sesi & Cookie Persistence**: setiap klien LAN memiliki koneksi ODBC, RAM cache, dan DS catalog terpisah yang terikat IP (`X-Session-Token` + `HttpOnly` cookie `RPGFLOW_SID` sehingga menekan `F5` tetap mempertahankan sesi login).
- **Kontrol Admin Lokal (`localhost`)**: pengelolaan Preset Library (`+ Preset` / hapus) dan tombol `⏻ Matikan Server` hanya diizinkan dari PC server (`127.0.0.1`).
- **Pembacaan Source 3-Layer & Direct Source**: otomatis mendeteksi lokasi source via metadata objek, fallback daftar source PF prioritas (Equation/ARCAD-aware), atau langsung membaca member via `#inp-srcf` / sintaks `LIB/SRCF(MBR)` tanpa memerlukan object metadata.
- **Kontrol Proses Penuh**: dilengkapi tombol **`■ Stop`** (`AbortController`) dan bar status proses permanen per menu/modal.

---

## Arsitektur Modular Proyek

Source code aplikasi telah disusun ulang secara modular berdasarkan tanggung jawab (*Separation of Concerns*) agar bersih, mudah dibaca, dan mudah dipelihara, dengan aset frontend terpisah:

```text
AS400-RPG-Flow-Reader/
├── .github/
│   └── workflows/
│       └── build-release.yml          # CI/CD: Test + Build Windows Portable EXE + GitHub Release
├── docs/
│   └── screenshots/                   # Capture tampilan fitur utama untuk dokumentasi
├── rpg_flow_reader/                   # Paket Python Utama (100% Pure Stdlib + pyodbc)
│   ├── __init__.py                    # Metadata versi paket
│   ├── config.py                      # Konstanta, regex, config.json atomik, preset library, logger & launcher dialog
│   ├── utils.py                       # Sanitasi teks SEU, validasi nama objek IBM i, pembentuk nama file export
│   ├── session.py                     # ThreadSafeLRUCache, SharedServerSourceCache, ClientSession, SessionManager & reaper
│   ├── ibmi_odbc.py                   # Deteksi driver ODBC, koneksi IBM i, 3-Layer Source Reader, Copybook, PGMREF & metadata
│   ├── analyzer/
│   │   ├── __init__.py
│   │   ├── helpers.py                 # Klasifikasi baris RPG III/IV/Hybrid/Full-Free/CL & ekstraktor SQL/ekspresi
│   │   └── engine.py                  # RPGDeadCodeAnalyzer (4-Pass + Pass-3B Dead-Code, Unused & Impact Engine)
│   ├── ds_parser.py                   # DSSpecStore, loader SYSCOLUMNS/DSPFFD, MiniDSParser & DS Exporters
│   ├── exporters.py                   # Pure-Stdlib Excel (.xlsx), Mermaid (.mmd), Draw.io (.drawio) & Process Flow (.txt)
│   ├── relasi.py                      # SQLite WAL Cache, Delta/Full Sync, *VARIABLE Tracer, PF->LF Keys & Impact Tree
│   ├── diff_engine.py                 # Side-by-Side RPG/CL Diff Engine & HTML/TXT Report Exporter
│   ├── web_ui.py                      # Loader & renderer template SPA (PyInstaller _MEIPASS-aware & Offline HTML)
│   ├── server.py                      # LANThreadingHTTPServer (gzip, security headers), REST API handler & CLI main()
│   └── web/                           # Frontend SPA Assets (terpisah rapi)
│       ├── index.html                 # Struktur markup SPA
│       ├── styles.css                 # Styling Dark & Light theme
│       └── app.js                     # Logika SPA JavaScript (terverifikasi node --check)
├── tests/
│   └── test_suite.py                  # 80 Unit & Integration Test otomatis (offline, termasuk HTTP loopback)
├── main.py                            # Entry point utama (`python main.py`)
├── as400_rpg_flow_web-v9.0.py         # Launcher kompatibilitas mundur (memanggil `rpg_flow_reader.server.main`)
├── config.example.json                # Contoh konfigurasi preset library & opsi server
├── requirements.txt                   # Dependensi minimal (`pyodbc`)
├── CHANGELOG_v9.0.md                  # Catatan perubahan versi
└── README.md                          # Dokumentasi proyek
```

---

## Persyaratan Sistem

- **Mode Portable `.exe` (Windows):**
  - Windows 10 / 11 / Windows Server (64-bit)
  - **IBM i Access Client Solutions — Windows Application Package (ODBC Driver 64-bit)**
- **Mode Source Code (Python):**
  - Python **3.10+** (disarankan Python 3.12)
  - Paket `pyodbc` (`pip install -r requirements.txt`)
  - Driver ODBC IBM i dengan arsitektur yang sama dengan Python (64-bit atau 32-bit)

---

## Cara Menjalankan

### A. Menggunakan Portable `.exe` (Direkomendasikan untuk Pengguna Windows)
1. Unduh [`AS400_RPG_Flow_v9.0.exe`](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/releases/latest/download/AS400_RPG_Flow_v9.0.exe).
2. Letakkan di folder kerja pilihan Anda (opsional: salin `config.example.json` menjadi `config.json` di folder yang sama).
3. Klik ganda `AS400_RPG_Flow_v9.0.exe` — dialog launcher konfigurasi akan muncul, lalu browser terbuka otomatis.

### B. Menjalankan dari Source Code (Python)
```bash
# 1. Install dependensi (hanya pyodbc)
pip install -r requirements.txt

# 2. (Opsional) Salin contoh konfigurasi
cp config.example.json config.json

# 3. Jalankan aplikasi
python main.py
```
> Launcher lama `python as400_rpg_flow_web-v9.0.py` tetap didukung penuh untuk kompatibilitas skrip/shortcut lama.

---

## Opsi CLI & Konfigurasi

| Flag CLI | Keterangan |
| :--- | :--- |
| `--port <0..65535>` | Menentukan port HTTP server (default dari `config.json` atau `8080`). |
| `--local-only` | Mengunci akses hanya ke `127.0.0.1` (mode pribadi). |
| `--lan` | Memaksa mode Multi-User LAN (`0.0.0.0`) agar bisa diakses rekan tim di jaringan lokal. |
| `--idle-timeout <menit>` | Batas waktu auto-logout sesi idle dalam menit (default `20` menit). |
| `--no-browser` | Menjalankan server tanpa membuka tab browser otomatis. |
| `--shared-cache` / `--no-shared-cache` | Mengaktifkan atau menonaktifkan Shared Server RAM Cache untuk 1 tim LAN. |
| `--no-dialog` | Melewati dialog launcher GUI dan langsung memakai konfigurasi `config.json` / CLI. |
| `--test` | Menjalankan seluruh suite pengujian otomatis (80 unit test offline). |

Contoh menjalankan server LAN headless pada port `8090` dengan Shared RAM Cache aktif:
```bash
python main.py --lan --port 8090 --shared-cache --no-dialog --no-browser
```

---

## Build Portable `.exe` Secara Lokal

Aplikasi sudah dilengkapi proteksi `sys.stdout` / `sys.stderr` saat `None` serta deteksi otomatis `sys._MEIPASS` untuk aset `rpg_flow_reader/web/`:

```powershell
pip install -r requirements.txt pyinstaller

pyinstaller --clean --noconfirm --onefile --noconsole `
  --name "AS400_RPG_Flow_v9.0" `
  --add-data "rpg_flow_reader/web;rpg_flow_reader/web" `
  main.py
```

Hasil build portable tunggal tersedia di `dist\AS400_RPG_Flow_v9.0.exe`.

---

## Pengujian Otomatis (80 Unit Test)

Seluruh komponen inti (RPG III/IV/Hybrid/Full-Free/CL Analyzer, DS Parser, Exporter XLSX/CSV/Mermaid/Draw.io, SQLite Delta Sync, Impact Tree, LF Relasi, Diff Engine, Cookie Session, dan HTTP Loopback Server) diuji secara offline:

```bash
# Validasi kompilasi seluruh modul Python
python -m compileall -q rpg_flow_reader tests main.py

# Validasi sintaks JavaScript SPA
node --check rpg_flow_reader/web/app.js

# Jalankan seluruh 80 unit test
python main.py --test
```

---

## Ringkasan Perbaikan & Penyempurnaan Terbaru

1. **Refaktor Arsitektur Modular**: memecah file monolitik 26.000+ baris menjadi paket `rpg_flow_reader/` yang terstruktur dan memisahkan aset frontend ke `rpg_flow_reader/web/{index.html,styles.css,app.js}`.
2. **Perbaikan Bug `SharedServerSourceCache.raw_keys`**: memperbaiki perbandingan host yang sebelumnya membandingkan terhadap referensi method (`self._h`) sehingga selalu mengembalikan list kosong.
3. **Perbaikan Eviksi Cache Direct Source (`LIB:SRCF`)**: menormalkan prefix `LIB:SRCF` pada `evict_analysis` dan `evict_cached_analysis` agar *Force Refresh* lintas-scope bekerja akurat.
4. **Konsistensi Shared RAM Cache Tim LAN**: mengaktifkan `SHARED_SOURCE_CACHE` proxy secara konsisten pada endpoint `/api/ds/load` dan `/api/rel/trace-var`.
5. **Hardening Error Handling ODBC & HTTP**: menangkap `AS400ConnectionLost` pada `/api/rel/analyze` & `/api/rel/export` serta exception umum pada `/api/ds/export` agar respons JSON error selalu bersih.
6. **Penyempurnaan RPG Diff**: menambahkan validasi library kosong (HTTP 400 jelas) serta dukungan sintaks member langsung `LIB/SRCF(MBR)` pada `Obj A` dan `Obj B`.
7. **Penyempurnaan Export Relasi PF→LF**: menyertakan data **LF Relasi** (Key Fields, Unique, Select/Omit) ke sheet ke-3 Excel (`.XLSX`), `.CSV`, dan laporan `.TXT`.
8. **CI/CD Build Windows Portable `.exe`**: penambahan workflow GitHub Actions untuk test otomatis, compile `AS400_RPG_Flow_v9.0.exe`, pembuatan `SHA256SUMS.txt`, dan publikasi GitHub Release.

---

<div align="center">
  <sub>Copyright © Hendrawan 2026. All rights reserved.</sub>
</div>
