<div align="center">

# AS/400 RPG Flow Reader

### Baca Kode IBM i / AS/400 Jadul Ribuan Baris dalam Hitungan Detik — Bukan Berjam-jam.

**Gratis • 100% Read-Only • Portable Windows `.exe` • Multi-User LAN • RPG III / RPG IV / Hybrid / Full-Free / SQLRPGLE / CL**

[![Download Portable EXE](https://img.shields.io/badge/Download%20Gratis-AS400__RPG__Flow__v1.0.exe-2563EB?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/releases/latest/download/AS400_RPG_Flow_v1.0.exe)
[![All Releases](https://img.shields.io/badge/GitHub%20Releases-v1.0.0-16A34A?style=for-the-badge&logo=github&logoColor=white)](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/releases)
[![Build Status](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/actions/workflows/build-release.yml/badge.svg)](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/actions/workflows/build-release.yml)

<br/>

![Dari Stres Membaca Kode AS/400 Jadul Menjadi Mudah & Cepat](docs/illustrations/hero_before_after.jpg)

*Kiri: pusing menelusuri ribuan baris kode usang di layar hijau yang penuh komentar mati & subroutine tak terpakai. Kanan: alur kode bersih, diagram otomatis, dan investigasi dampak instan di browser modern.*

</div>

---

## Pernah Merasakan Ini Saat Menangani Program IBM i / AS/400?

- Harus **investigasi bug produksi** atau **memodifikasi program lama**, tetapi source-nya mencapai **5.000–15.000 baris** RPG Fixed-Format / Hybrid yang penuh komentar tua, subroutine mati, dan variabel tidak terpakai.
- Harus menelusuri alur **dari ujung ke ujung** (*CL pemanggil → RPG utama → sub-program → Physical File → Logical File*) secara manual satu per satu di SEU hingga kepala terasa pening dan rawan terlewat.
- Bingung saat mau mengubah tabel/PF: *"Program mana saja yang terdampak? LF mana yang punya Key & Select/Omit terkait? Ada tidak panggilan program dinamis lewat variabel?"*
- Sulit membandingkan versi source antar library (`PRD` vs `DEV`) karena tercampur ratusan baris komentar, atau harus mengecek *dead-code* & *unused variable* secara manual saat **Code Review**.

**Sekarang tidak perlu stres lagi.**
**AS/400 RPG Flow Reader** hadir sebagai solusi **gratis** yang mengubah cara Anda membaca, meninjau, dan menginvestigasi kode IBM i / AS/400 — dari proses berjam-jam menjadi **hitungan detik**.

---

## Satu Aplikasi untuk Investigasi Ujung ke Ujung

<div align="center">

![Alur Investigasi Ujung ke Ujung](docs/illustrations/end_to_end_investigation.jpg)

</div>

Cukup masukkan nama Library dan Object Program (atau file PF/LF), aplikasi langsung membongkar seluruh isi dan keterkaitannya secara otomatis:

| Kebutuhan Harian Developer | Solusi Otomatis di AS/400 RPG Flow Reader |
| :--- | :--- |
| **Memahami alur program lama dengan cepat** | Membersihkan noise (baris kosong, komentar mati, dead-code) menjadi **Clean Flow** yang jernih, lengkap dengan **Flow Diagram** otomatis (Alur Proses, Call Graph, Flowchart → Export Mermaid & Draw.io). |
| **Investigasi sebelum Modify / Tracing Bug** | Menelusuri program dari **ujung ke ujung** lewat **Drill-Down CALL**, **Matriks Dampak CRUD/CALL/DTAARA**, **Multi-Level Impact Tree (1–10 Level)**, **LF Relasi (Key & Select/Omit)**, hingga **Trace `*VARIABLE`**. |
| **Code Review & Audit Kualitas Kode** | Mendeteksi otomatis **Unreachable Code**, **Unused Subroutine/Procedure**, **Unused Variable/DS/File**, dan **Write-Only Variable** di mode **Audit / Marked View**. |
| **Compare Source Antar Environment** | Membandingkan dua source secara **Side-by-Side Diff** (mode mentah SEU maupun abaikan komentar) dengan navigasi lompat perbedaan (`▲/▼ Beda`) & export laporan HTML/TXT. |
| **Membaca Layout Memori Data Structure** | Menghitung posisi byte (`START`–`END`), panjang, tipe data, mendeteksi **GAP / OVERLAP**, dan menghasilkan **JSON Payload** siap pakai tanpa perlu compile. |
| **Aman 100% di Lingkungan Produksi** | **100% Read-Only & Pure-RAM** — tidak pernah mengubah objek apa pun di server IBM i Anda. |

---

## Fitur Lengkap & Tampilan Hasil Program

### 1. Clean Flow Viewer, Outline Navigator & Drill-Down Ujung ke Ujung

Ubah ribuan baris kode RPG III, RPG IV Fixed-Format, Hybrid, Full-Free (`**FREE`), SQLRPGLE, maupun CL/CLLE menjadi tampilan modern yang super nyaman dibaca:
- **Clean Flow otomatis**: menyingkirkan baris kosong, komentar mati, dan blok tidak terjangkau agar mata langsung fokus pada logika bisnis aktif.
- **Outline & Navigator**: rangkuman instan jumlah baris aktif/dihapus, daftar *Unused Declarations*, *Warnings*, serta daftar seluruh `BEGSR` & `DCL-PROC` (aktif maupun mati) untuk melompat seketika.
- **Block Inspector & Where-Used**: klik ganda variabel untuk melihat seluruh titik *Read/Write* di seluruh program, atau klik nama program pada `CALL`/`CALLP`/`EXTPGM` untuk **Drill-Down** langsung ke program tujuannya (dilengkapi tombol `← Kembali`).
- **Nyaman di Mata**: mendukung folding blok, mode **Fokus Blok**, pencarian cepat (`Ctrl+F` mode *Loncat* atau *Filter*), zoom font (`A-`/`A+`), tema **Dark / Light**, dan export **Viewer Offline (`.HTML`)** mandiri yang bisa dibagikan tanpa koneksi AS/400.

![Clean Flow Viewer](docs/screenshots/01_clean_flow_viewer.png)

---

### 2. Audit / Marked View — Deteksi Dead-Code & Unused untuk Code Review

Jadikan proses **Code Review** dan pembersihan kode usang jauh lebih akurat dan objektif:
- Menandai secara transparan setiap baris **Unreachable Code** (kode setelah `RETURN` / `LEAVESR` / `GOTO`), **Unused Subroutine / Procedure**, **Static-False Branch**, **Unused Variable / DS**, **Write-Only Variable**, dan **Unused / Unverified File**.
- Mengenali sintaks modern maupun legacy: `FOR-EACH`, `ON-EXIT`, `LEAVESR`, `DATA-INTO` / `DATA-GEN`, `DTAARA` (`IN`/`OUT`), `EXEC SQL` (termasuk CTE & host variable bertingkat), serta opcode 5-karakter RPG III.
- Hasil audit dapat langsung diunduh dalam format `Marked Audit (.TXT)` maupun `Clean Flow (.TXT)`.

![Audit / Marked View](docs/screenshots/02_audit_marked_view.png)

---

### 3. Matriks Dampak Program — CRUD Database, External CALL, DTAARA & SRVPGM

Sebelum mengubah satu baris kode pun, lihat seluruh peta dampak eksternal program dalam 3 tab ringkas:
- **Database / File CRUD**: merangkum seluruh akses file/tabel dari RPG I/O (`CHAIN`, `READ`, `WRITE`, `UPDATE`, `DELETE`), `DSPPGMREF`, dan `EXEC SQL` lengkap dengan badge operasi (`READ`, `WRITE`, `UPDATE`, `DELETE`) dan tombol nomor **SEQ** yang langsung melompat ke baris sumbernya.
- **External Program CALL**: merangkum semua program yang dipanggil (`CALL`, `CALLP`, `EXTPGM`, `EXEC SQL CALL`, termasuk panggilan dinamis).
- **DTAARA & SRVPGM**: melacak ketergantungan Data Area dan Service Program.
- Satu klik **Export Excel (`.XLSX`)** siap dilampirkan untuk dokumen spesifikasi teknis atau *change request*.

![Matriks Dampak Program](docs/screenshots/03_impact_matrix.png)

---

### 4. Flow Diagram Otomatis — Alur Proses, Call Graph, Mermaid & Draw.io

Tidak perlu menggambar diagram alur secara manual lagi — program langsung membuatkan diagramnya untuk Anda:
- **Alur Proses (Start → Stop)**: memvisualisasikan tulang punggung eksekusi program lengkap dengan operasi I/O & CALL, tersedia dalam mode **Flow Besar (Spine + I/O)** dan **Super Ringkas** dengan kontrol buka/lipat per level.
- **Call Graph Program** & **Flowchart per SR / Proc**: pahami hubungan antar subroutine maupun detail percabangan di dalam satu routine.
- **Siap Dokumentasi**: salin langsung sebagai kode **Mermaid (`.mmd`)**, unduh ringkasan **Alur Proses (`.TXT`)**, atau unduh file **Draw.io (`.DRAWIO`)** yang sudah ditata rapi dengan tata letak *column-wrapping* anti-mengular agar mudah diedit di diagrams.net.

![Flow Diagram Interaktif](docs/screenshots/04_flow_diagram.png)

**Contoh Hasil Export File `.drawio` (Dibuka di Draw.io / diagrams.net):**
Diagram lengkap dengan *START → EXSR → Percabangan `IF` (Ya/Tidak) → Database I/O & `EXEC SQL` → External `CALL` → Column-Wrap otomatis → `RETURN` / `STOP`* — langsung siap diedit atau dimasukkan ke dokumen desain teknis:

![Contoh Hasil Flowchart Draw.io](docs/screenshots/04b_drawio_flowchart_output.png)

---

### 5. Spek DS Reader — Layout Memori, Cek Gap/Overlap & JSON Payload

Memahami struktur Data Structure (DS) RPG — terutama untuk integrasi API, Gateway, atau parameter panjang — menjadi sangat mudah:
- Menghitung otomatis posisi byte (`START`–`END`), panjang, dan tipe data untuk `SAMEPOS`, `OVERLAY`, `EXTNAME`, `LIKEDS` bertingkat, `DIM`, `OCCURS`, `PREFIX`, hingga penarikan definisi kolom PF/LF secara *on-demand*.
- **Deteksi Integritas Posisi Otomatis**: langsung memberi peringatan bila ada **GAP** atau **OVERLAP** antar field.
- **JSON Payload Generator**: otomatis membentuk struktur contoh JSON dari DS RPG Anda.
- Mendukung pemuatan multi-program sekaligus serta export ke **Excel (`.XLSX`)**, **`.CSV`**, **`.TXT`**, dan **`.JSON`**.

![Spek DS Reader](docs/screenshots/05_ds_spec_reader.png)

---

### 6. Relasi Objek — Tab LF Relasi (Key Fields & Select/Omit)

Saat menginvestigasi Physical File (PF) atau Logical File (LF), lihat seluruh turunan LF secara lengkap dalam satu layar:
- Menampilkan daftar seluruh **Logical File** terkait beserta badge **`UNIQUE`**, urutan **Key Field(s)** (*Ascending/Descending*, posisi key, tipe data, panjang, dan deskripsi kolom).
- Menampilkan aturan **Select / Omit** (`SELECT` / `OMIT` beserta kondisi pembandingnya) sehingga Anda tidak salah memilih LF saat menulis query atau modifikasi program.
- Dilengkapi tombol **Salin Report Teks** dan ikut terekspor ke **Excel (`.XLSX`)**, **`.CSV`**, dan **`.TXT`**.

![Relasi Objek — LF Relasi](docs/screenshots/06_relasi_lf_keys.png)

---

### 7. Relasi Objek — Multi-Level Impact Tree (1–10 Level) & Trace `*VARIABLE`

Ketahui seluruh rantai dampak lintas library sebelum melakukan modifikasi atau saat melacak akar masalah bug:
- **Downstream (Callee) & Upstream (Where-Used)**: lacak program mana memanggil apa, dan file PF/LF mana yang dipakai oleh program apa saja — berkecepatan milidetik berkat cache SQLite lokal.
- **Multi-Level Impact Tree (1–10 Level)**: petakan rantai ketergantungan hingga 10 tingkat kedalaman (Downstream maupun Upstream) lengkap dengan pelindung siklus (*Cycle Guard*) dan tabel detail setiap hop.
- **Trace `*VARIABLE`**: lacak panggilan program dinamis berbasis variabel (`CALL wPgm` / `CALL PGM(&PGM)`) dari source RPG maupun CL.
- **Delta Sync Cerdas**: sinkronisasi cache relasi hanya mengambil objek yang berubah, sehingga ringan bagi server AS/400 dan aman bagi user dengan otoritas terbatas.

![Relasi Objek — Multi-Level Impact Tree](docs/screenshots/07_relasi_impact_tree.png)

---

### 8. Side-by-Side Source Diff — Compare Program Cepat & Presisi

Bandingkan dua versi source program (misalnya `PRDLIB` vs `DEVLIB`, atau dua member berbeda `LIB/SRCF(MBR)`) berdampingan secara visual:
- **Mode Mentah 100% (SEU)** vs **Mode Abaikan Komentar**: saring perubahan komentar agar langsung fokus pada perbedaan logika kode.
- Opsi **Abaikan Spasi**, **Hanya Berbeda**, dan tombol lompat cepat **`▲ Beda` / `▼ Beda`** antar titik perubahan.
- Mendukung export **Report HTML (`.HTML`)** berwarna dan **Unified Diff (`.TXT`)** untuk bukti review atau dokumentasi rilis.

![Side-by-Side RPG Diff](docs/screenshots/08_side_by_side_diff.png)

---

## Satu PC Server untuk Satu Tim LAN — Aman & Tanpa Ribet

<div align="center">

![Kolaborasi Tim Developer via LAN](docs/illustrations/team_collaboration_lan.jpg)

</div>

- **Jalankan di Satu PC, Akses dari Browser Mana Saja di LAN**: cukup jalankan aplikasi di satu laptop/server, seluruh anggota tim bisa langsung mengaksesnya lewat browser tanpa perlu install Python atau driver ODBC di tiap komputer.
- **Sesi Terisolasi & Aman**: setiap pengguna login dengan akun AS/400 masing-masing, sesi terikat IP dengan proteksi auto-logout saat idle, dan refresh (`F5`) tetap mempertahankan sesi login.
- **Shared RAM Cache Opsional**: aktifkan cache tim LAN agar program yang sudah dibuka rekan tim dapat dimuat ulang secara instan (0 query tambahan ke AS/400).
- **Pembacaan Source 3-Layer + Mode Langsung**: otomatis menemukan lokasi source melalui metadata objek, fallback library prioritas, atau langsung baca member dengan format `LIB/SRCF(MBR)`.

---

## Mulai Pakai dalam 30 Detik

### Opsi 1: Download Portable Windows `.exe` (Paling Mudah — Tanpa Install Python)

1. Unduh file portable siap pakai:
   👉 **[Download AS400_RPG_Flow_v1.0.exe](https://github.com/hendrawanrpl42-coder/AS400-RPG-Flow-Reader/releases/latest/download/AS400_RPG_Flow_v1.0.exe)**
2. Pastikan **IBM i Access Client Solutions (ODBC Driver 64-bit)** sudah terpasang di PC/server Windows.
3. Klik ganda `AS400_RPG_Flow_v1.0.exe` — pilih mode lokal atau LAN di dialog launcher, lalu browser akan terbuka otomatis.

### Opsi 2: Jalankan dari Source Code (Python 3.10+)

```bash
# 1. Install satu-satunya dependensi eksternal (pyodbc)
pip install -r requirements.txt

# 2. (Opsional) Salin contoh konfigurasi preset library
cp config.example.json config.json

# 3. Jalankan aplikasi
python main.py
```

#### Opsi Command Line (CLI)

| Flag | Fungsi |
| :--- | :--- |
| `--port <0..65535>` | Menentukan port HTTP server (default `8080`). |
| `--local-only` | Membatasi akses hanya dari `127.0.0.1`. |
| `--lan` | Mengaktifkan mode Multi-User LAN (`0.0.0.0`). |
| `--idle-timeout <menit>` | Mengatur batas auto-logout idle (default `20` menit). |
| `--shared-cache` / `--no-shared-cache` | Mengaktifkan / menonaktifkan Shared RAM Cache tim LAN. |
| `--no-dialog` | Melewati dialog launcher GUI dan langsung menjalankan server. |
| `--no-browser` | Tidak membuka tab browser secara otomatis. |
| `--test` | Menjalankan seluruh 80 pengujian otomatis secara offline. |

Contoh menjalankan server tim LAN secara headless di port `8090`:
```bash
python main.py --lan --port 8090 --shared-cache --no-dialog --no-browser
```

---

## Struktur Proyek Modular

Dibangun dengan arsitektur Python modular **Pure Stdlib + `pyodbc`** dan aset web terpisah agar bersih, ringan, dan mudah dikembangkan lebih lanjut oleh komunitas:

```text
AS400-RPG-Flow-Reader/
├── .github/workflows/
│   └── build-release.yml       # Otomatisasi Test & Build Portable Windows EXE
├── docs/
│   ├── illustrations/          # Ilustrasi visual produk
│   └── screenshots/            # Tangkapan layar seluruh fitur utama
├── rpg_flow_reader/            # Paket Inti Aplikasi
│   ├── analyzer/               # Mesin analisis RPG III/IV/Hybrid/Full-Free & CL
│   │   ├── helpers.py
│   │   └── engine.py
│   ├── web/                    # Aset Frontend SPA terpisah
│   │   ├── index.html
│   │   ├── styles.css
│   │   └── app.js
│   ├── config.py               # Konfigurasi, preset library, logger & launcher
│   ├── utils.py                # Validasi nama IBM i & sanitasi SEU
│   ├── session.py              # Manajemen sesi multi-user & LRU RAM cache
│   ├── ibmi_odbc.py            # Konektor ODBC & pembaca source 3-layer
│   ├── ds_parser.py            # Data Structure Spec Reader & JSON/Excel exporter
│   ├── exporters.py            # Pure-Stdlib Excel, Mermaid & Draw.io exporter
│   ├── relasi.py               # SQLite Relasi Cache, PF->LF Keys & Impact Tree
│   ├── diff_engine.py          # Mesin perbandingan source Side-by-Side Diff
│   ├── web_ui.py               # Renderer template SPA & Offline HTML Viewer
│   └── server.py               # Multi-User LAN HTTP Server & REST API
├── tests/
│   └── test_suite.py           # 80 Unit & Integration Test otomatis
├── main.py                     # Entry point utama aplikasi
├── config.example.json         # Contoh file konfigurasi
└── requirements.txt            # Dependensi minimal (pyodbc)
```

---

## Build `.exe` Sendiri & Pengujian Otomatis

```bash
# Jalankan validasi sintaks & 80 unit test (offline, tanpa butuh AS/400)
python -m compileall -q rpg_flow_reader tests main.py
node --check rpg_flow_reader/web/app.js
python main.py --test
```

```powershell
# Compile menjadi 1 file portable Windows .exe via PyInstaller
pip install -r requirements.txt pyinstaller
pyinstaller --clean --noconfirm --onefile --noconsole `
  --name "AS400_RPG_Flow_v1.0" `
  --add-data "rpg_flow_reader/web;rpg_flow_reader/web" `
  main.py
```

---

<div align="center">

**Dibuat untuk membantu developer IBM i / AS/400 bekerja lebih cepat, tenang, dan percaya diri.**

<sub>Copyright © Hendrawan 2026. All rights reserved.</sub>

</div>
