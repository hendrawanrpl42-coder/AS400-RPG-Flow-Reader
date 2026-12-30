# Changelog AS/400 RPG Flow Web — v9.0

**Lokasi File Utama:** `d:\Kerjaan\XXXX\AS400\JUPAI\BACA FLOW CODE\as400_rpg_flow_web-v9.0.py`  
**Backup Versi Sebelumnya (tidak diubah):** `d:\Kerjaan\XXXX\AS400\JUPAI\BACA FLOW CODE\as400_rpg_flow_web-v8.7.py`  
**Dependensi:** 100% Pure Python Stdlib + `pyodbc` (siap PyInstaller `.exe`).

---

## 1. Perbaikan Bug Utama

- **Parser & Dead-Code Analyzer RPG (`RPGDeadCodeAnalyzer`)**:
  - Perbaikan dukungan opcode RPG III 5-karakter & operasi I/O (`UPDAT`, `REDPE`, `DELET`, `UNLCK`, `EXCPT`, `COMIT`, `DEFN`, `XFOOT`, `RETRN`).
  - Dukungan lengkap statement Free/Hybrid modern: `FOR-EACH` (kini melapor `op = "FOR-EACH"`, bukan `"FOR"`), `ON-EXIT`, `LEAVESR`, *dtaara* (`IN`/`OUT`/`DTAARA`), serta `DATA-INTO` / `DATA-GEN` (termasuk ekstraksi parser/generator `%PARSER(...)` / `%GEN(...)` dan `DCL-C` untuk `EXTPGM(C_PGM)`).
  - Dukungan kode Hybrid tanpa `**FREE` yang diawali atribut warna SEU sebelum tanda `*`, serta pemulihan keterjangkauan via `TAG` dan `OPEN`/`CLOSE` terhadap deteksi `UNUSED_FILE`.
  - Peningkatan parser `EXEC SQL`: host variable bertingkat 3 (`:root.sub.fld :wInd`), mengabaikan alias CTE (`WITH cte1 AS (...)`) dari matriks CRUD tabel, serta ekstraksi pemanggilan stored procedure (`EXEC SQL CALL`).
- **CL Analyzer (`_run_cl_analysis`) & Pelacakan Dinamis**:
  - Memperbaiki dukungan `RTVDTAARA` multi-baris / posisional dan pemisahan `_full_impact_crud` / `_full_impact_calls` (tetap menyimpan referensi lengkap termasuk di dalam `SUBR` mati) dari `impact_crud` / `impact_calls` (yang menyaring blok mati `dead_idxs`).
  - Memperbaiki regex `re_cl_chg_lit` pada `_parse_source_for_dynamic_calls_rel` agar ekspresi penggabungan CL (`CHGVAR VAR(&P) VALUE('MY' *CAT %SST(&X 1 4))`) tidak salah diklasifikasikan sebagai literal `'MY'`, melainkan terdeteksi sebagai `DYNAMIC_PATTERN`.
- **DS Spec Parser (`MiniDSParser`, `DSSpecStore`)**:
  - Memperbaiki perhitungan `SAMEPOS`, konstanta pada panjang/dimensi `DIM(C_DIM)`, `EXTNAME('LIB/PF':'FMT')`, konversi ukuran byte `UCS2` dan `B` 18-digit (`8` byte), perlindungan `missing_cols`, serta nested `LIKEDS(parent.child)`.
- **Exporter (CSV / XLSX / Mermaid / Draw.io)**:
  - Menambahkan netralisasi *formula injection* pada `_sanitize_xlsx_text` dan exporter CSV (`=`, `+`, `-` non-numerik, `@`, `\t`, `\r` diawali `'`), serta sanitasi label Mermaid (`html` escape + pemangkasan panjang) dan atribut `html=0;` pada Draw.io XML.
- **Konfigurasi, Rendering HTML & Diff (`compute_rpg_diff`, `render_web_ui_html`)**:
  - Guard tipe boolean vs integer pada `load_app_config` (`port`, `idle_timeout`) dan penyimpanan atomik via `.tmp` + `os.replace`.
  - Rendering template `render_web_ui_html` dalam satu pass dengan escaping aman terhadap marker placeholder dan tag `<script>`.
  - Perbaikan diff untuk baris data `**CTDATA` serta komentar blok `/* ... // ... */`.

---

## 2. Optimasi Performa & Konkurensi

- **Caching RAM Thread-Safe (`ThreadSafeLRUCache` & `SharedServerSourceCache`)**: LRU per-sesi (`ANALYSIS_CACHE_MAX = 15`, `SHARED_RAM_CACHE_MAX = 120`) serta cache tim LAN opsional (`SHARED_SERVER_ANALYSIS_MAX = 40`, `SHARED_SERVER_RAW_MAX = 300`) termasuk eviksi terkoordinasi untuk entri metadata `FILEMETA_V5`.
- **SQLite Cache Relasi & Delta Sync**:
  - Mode WAL + pemangkasan indeks redundan sambil mempertahankan indeks kunci (`idx_rel_tgt`, `idx_var_src`).
  - Perlindungan otoritas terbatas (`DELTA_AUTH_SAFE`) saat `sync_delta_library_sqlite` mendeteksi selisih jumlah objek > 10%, serta pembersihan `dbr_rel` saat `sync_full_library_sqlite`.
  - Snapshot status (`get_rel_status_snapshot`), `max_nodes` truncation pada `build_multilevel_impact_tree`, dan baris tabel relasi untuk target `*VARIABLE`.
- **HTTP Server Multi-User (`LANThreadingHTTPServer`, `RPGFlowHTTPHandler`) & UI SPA**:
  - Kompresi HTTP `Content-Encoding: gzip`, header keamanan (`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`), validasi JSON `400`/`403`/`413`, isolasi sesi per-IP (`SessionManager` + `MAX_SESSIONS_PER_IP` + perlindungan `in_flight` saat idle reaping).
  - UI SPA teroptimasi untuk file 13.000+ baris dengan kontrol sinkronisasi relasi terkoordinasi (`stopRelSyncPolling`, `activeSyncPromise`) dan mode offline HTML mandiri.

---

## 3. Adaptasi Lingkungan Internal IBM i (Equation CBS / ARCAD / Gateway WSV)

- **Pengecualian Schema ARCAD pada Lookup Metadata**: `lookup_file_metadata_ram` menyaring schema generasi ARCAD (`NOT LIKE 'EQ1A%'`) saat fallback pencarian lintas library data (`KFIL*`, `KEXT*`, `KWRK*`, `BTPN*`).
- **Prioritas Download Source 3-Layer**: `download_source_3layer_ram` menjaga isolasi library eksplisit vs scope library dengan prioritas source Equation (`EQCPYLESRC`, `QRPGLESRC`, dll.).
- **Pemisahan Prefix Runtime IBM i (`IBM_PGM_RUNTIME_PREFIXES` vs `IBM_SRVPGM_RUNTIME_PREFIXES`)**: Pemanggilan `*PGM` seperti `QSNDDTAQ` tidak lagi ikut tersaring bersama prefix `*SRVPGM`.
- **Dukungan Pola Internal Gateway WSV**: Pengujian end-to-end mencakup pola `GZH731`, `DATA-INTO`/`DATA-GEN` (`YAJLINTO`/`YAJLDTAGEN`), `DCL-PR ... EXTPGM(W#PGM)`, `EXTNAME` + `SAMEPOS`, dan komentar SEU `<*š`.
- **Klasifikasi Error Koneksi ODBC (`_check_conn_error`)**: Error SQL non-koneksi (mis. `42S02`) tidak memutus sesi, sedangkan link failure (mis. `08S01`) melempar `AS400ConnectionLost`.

---

## 4. Hasil Verifikasi (Setelah Edit Final)

1. **Kompilasi Bytecode (`python -m py_compile`)**: Lolos (`exit code 0`).
2. **Unit Test Otomatis (`python as400_rpg_flow_web-v9.0.py --test`)**: **70 / 70 test OK** (`Ran 70 tests in 1.296s`, 0 gagal, 0 error), mencakup `test_01`–`test_46` (regresi) dan `test_47`–`test_70` (fitur, perbaikan bug, keamanan HTTP loopback `gzip`/`403`/`200`/`400`, dan pola internal).
3. **Validasi Sintaks JavaScript UI (`node --check`)**: Seluruh blok `<script>` hasil ekstrak `render_web_ui_html` (`211.228` byte) lolos `node --check` (`exit code 0`).
4. **Benchmark RPGLE 15.003 Baris (Offline)**:
   - `RPGDeadCodeAnalyzer`: `1.2569 detik` (`ACTIVE=14842`, `DEAD=161`).
   - `MiniDSParser` (`parse_local_only`): `0.1458 detik`.

---

## 5. Cara Menjalankan & Build PyInstaller `.exe`

### Menjalankan Langsung (Python)
```powershell
python "d:\Kerjaan\XXXX\AS400\JUPAI\BACA FLOW CODE\as400_rpg_flow_web-v9.0.py"
```

**Opsi CLI yang tersedia:**
- `--port <0..65535>` — Menentukan port HTTP (default dari `config.json` / `8080`).
- `--local-only` — Mengunci akses hanya ke `127.0.0.1`.
- `--lan` — Memaksa mode Multi-User LAN (`0.0.0.0`).
- `--idle-timeout <menit>` — Batas auto-logout idle dalam menit.
- `--no-browser` — Tidak membuka browser otomatis saat server mulai.
- `--shared-cache` / `--no-shared-cache` — Mengaktifkan/menonaktifkan Shared RAM Cache untuk 1 Tim LAN.
- `--no-dialog` — Melewati dialog konfigurasi launcher.
- `--test` — Menjalankan suite unit test otomatis (offline).

### Build `.exe` Tunggal via PyInstaller
File sudah dilengkapi proteksi `sys.stdout` / `sys.stderr` saat `None` sehingga aman dijalankan dalam mode tanpa konsol:
```powershell
pyinstaller --onefile --noconsole --name "AS400_RPG_Flow_v9.0" "d:\Kerjaan\XXXX\AS400\JUPAI\BACA FLOW CODE\as400_rpg_flow_web-v9.0.py"
```
