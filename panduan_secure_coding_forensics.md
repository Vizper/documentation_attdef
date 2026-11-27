# Panduan Secure Coding: Forensics / Log Analysis (CTF Attack & Defense)

> [!NOTE]
> Dokumen ini disusun khusus untuk pelatihan **CTF Attack & Defense** dengan fokus pada **keamanan *tooling* forensik, integritas *pipeline* analisis log, dan sanitasi laporan insiden** bagi pengembang junior. Seluruh contoh bersifat edukatif, defensif, dan tidak menyertakan *payload* eksploitasi maupun cara memalsukan bukti.

> [!IMPORTANT]
> **Prinsip Utama Keamanan Forensik:** Setiap log, paket jaringan, arsip, dan artefak yang diambil dari sistem terduga insiden **harus diperlakukan sebagai masukan tidak terpercaya (*untrusted input*)**. Alat analisis yang tidak aman justru bisa menjadi titik kompromi kedua bagi mesin analis atau server SIEM.

## Daftar Isi

1. [Log Injection](#1-log-injection)
2. [Parsing Log Tidak Aman](#2-parsing-log-tidak-aman)
3. [Path Traversal pada Tool Forensik](#3-path-traversal-pada-tool-forensik)
4. [Deserialisasi Artefak](#4-deserialisasi-artefak)
5. [Validasi File Evidence](#5-validasi-file-evidence)
6. [Sanitasi Output Laporan](#6-sanitasi-output-laporan)

---

## 1. Log Injection

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Log Injection** | `logging.info(f"LOGIN_FAIL user={user}")` | Gunakan *structured logging* (JSON) + bersihkan karakter kontrol (`\r`, `\n`, `\x1b`) | Pastikan setiap kejadian tercatat sebagai satu entri terstruktur yang utuh dan netralkan karakter pemisah baris serta *ANSI escape sequence*. | Uji masukan berisi karakter baris baru (`\r`, `\n`) dan karakter kontrol; pastikan hanya 1 baris log JSON valid yang tercipta. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Log Injection (Injeksi Log / CRLF & Control Character Injection).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Jika aplikasi menuliskan data masukan pengguna mentah ke log teks datar tanpa sanitasi, karakter ganti baris (`\r`, `\n`) atau urutan kontrol terminal (*ANSI escape*) dapat memecah format baris log, mengacaukan korelasi SIEM/parser otomatis, mengaburkan jejak audit, atau mengganggu tampilan terminal analis.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import logging

   def catat_gagal_login(username: str, ip: str):
       # Tidak aman: karakter baris baru atau kontrol di username langsung ditulis ke log teks
       logging.info(f"LOGIN_FAIL user={username} ip={ip}")
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import json, logging, re

   CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

   def bersihkan_nilai_log(nilai: str, max_len: int = 128) -> str:
       # Aman: hapus karakter kontrol/newline/ESC dan batasi panjang field
       return CTRL_RE.sub(" ", nilai)[:max_len]

   def catat_gagal_login(username: str, ip: str):
       # Aman: gunakan structured logging (JSON satu baris per kejadian)
       entri = {
           "event": "login_fail",
           "user": bersihkan_nilai_log(username),
           "ip": bersihkan_nilai_log(ip, max_len=45),
       }
       logging.info(json.dumps(entri, ensure_ascii=True))
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Gunakan **Structured Logging** (format JSON per baris / NDJSON) agar batas antar-field dan antar-record dijamin secara sintaksis oleh serializer, bukan oleh spasi/baris baru.
   - Hapus atau *escape* karakter kontrol ASCII (`0x00–0x1F`, `0x7F`, termasuk `\r`, `\n`, `\t`, dan `ESC`/`\x1b`) sebelum ditulis ke log.
   - Batasi panjang maksimum tiap field log agar masukan sangat panjang tidak memicu pemenuhan disk (*log flooding / DoS*).
   - Jangan pernah mencatat data rahasia sensitif (kata sandi, kunci sesi, token API) ke dalam berkas log.
6. **Checklist verifikasi/regresi:**
   - [ ] Uji pencatatan masukan yang mengandung `\n`, `\r\n`, dan karakter kontrol ASCII; verifikasi berkas log tetap bertambah tepat **1 baris** JSON yang valid.
   - [ ] Verifikasi *pipeline* SIEM / parser log dapat mem-parsing seluruh baris log tanpa galat.
   - [ ] Pastikan kata sandi, header `Authorization`, dan kunci rahasia tidak muncul di berkas log.
7. **Referensi standar:**
   - **CWE-117:** Improper Output Neutralization for Logs
   - **CWE-93:** Improper Neutralization of CRLF Sequences
   - **OWASP Cheat Sheet:** Logging Cheat Sheet

---

## 2. Parsing Log Tidak Aman

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Unsafe Log Parsing** | Membaca seluruh log ke RAM + regex ambigu (`(.+)+`) atau melempar isi log ke `shell=True` / `eval()` | Baca per baris (*streaming*) dengan batas panjang baris, pakai parser JSON atau regex berwaktu linear tanpa shell/`eval` | Perlakukan baris log sebagai data tak terpercaya: batasi konsumsi memori/CPU (cegah ReDoS), hindari `eval`/shell, dan validasi format setiap field. | Uji parser dengan baris sangat panjang dan berkas log besar; pastikan penggunaan CPU dan memori tetap stabil (linear) tanpa *hang*. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Parsing Log Tidak Aman (*ReDoS, Unbounded Memory Consumption, & Unsafe Evaluation*).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** *Pipeline* analisis log atau skrip pemantauan CTF sering berjalan otomatis secara berkala. Jika parser memuat seluruh berkas sekaligus ke memori (`read()`), memakai *regular expression* bersarang yang rentan *catastrophic backtracking* (ReDoS), atau meneruskan isi log ke perintah shell/`eval`, maka satu baris log abnormal saja dapat membuat sistem pemantauan macet (*blindness / DoS*) atau membahayakan mesin analis.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import re

   # Tidak aman: pola kuantifier bersarang rentan ReDoS + membaca seluruh file sekaligus
   POLA_BURUK = re.compile(r"^event=(\w+)+ user=(.+)+$")

   def hitung_event(path_log: str) -> int:
       isi = open(path_log, "r", encoding="utf-8").read()
       return sum(1 for baris in isi.splitlines() if POLA_BURUK.match(baris))
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import json

   MAX_LINE_BYTES = 8192

   def hitung_event(path_log: str, target_event: str) -> int:
       total = 0
       # Aman: streaming per baris dengan batas panjang dan parser JSON terstruktur
       with open(path_log, "r", encoding="utf-8", errors="replace") as fp:
           for baris in fp:
               if len(baris) > MAX_LINE_BYTES:
                   continue  # Lewati baris abnormal yang terlalu panjang
               try:
                   data = json.loads(baris)
               except json.JSONDecodeError:
                   continue
               if isinstance(data, dict) and data.get("event") == target_event:
                   total += 1
       return total
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Proses berkas log secara **streaming** baris demi baris (`for baris in fp:`), jangan memuat berkas berukuran gigabyte sekaligus ke RAM.
   - Terapkan batas panjang baris maksimum (*max line length*) dan *timeout* pemrosesan.
   - Prioritaskan format terstruktur (`json.loads`) daripada regex rumit; jika regex tetap diperlukan, hindari kuantifier bersarang (`(.+)+`, `(a|aa)+`) dan gunakan kelas karakter spesifik yang terikat (`^...$`).
   - Jangan pernah memanggil `eval()`, `exec()`, atau `subprocess(..., shell=True)` terhadap nilai yang diekstrak dari log.
6. **Checklist verifikasi/regresi:**
   - [ ] Uji parser terhadap berkas log berisi baris rusak (*malformed*), karakter non-UTF8, dan baris melebihi `MAX_LINE_BYTES`; pastikan parser tidak *crash* maupun *hang*.
   - [ ] Audit semua ekspresi reguler di skrip analitik agar bebas dari pola *nested quantifier* (ReDoS).
   - [ ] Pastikan tidak ada pemanggilan `eval`, `exec`, atau `shell=True` yang menerima field hasil *parsing* log.
7. **Referensi standar:**
   - **CWE-1333:** Inefficient Regular Expression Complexity (ReDoS)
   - **CWE-400:** Uncontrolled Resource Consumption
   - **CWE-78:** OS Command Injection
   - **OWASP:** Regular Expression Denial of Service (ReDoS) Prevention

---

## 3. Path Traversal pada Tool Forensik

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Path Traversal (Zip Slip) pada Tool Forensik** | `zipfile.ZipFile(arsip).extractall(out_dir)` | Iterasi entri satu per satu, tolak *symlink*, kanonisasi path (`resolve()` + `is_relative_to`), dan batasi total ukuran ekstraksi | Jangan percaya nama jalur di dalam arsip bukti (`.zip`/`.tar`); verifikasi setiap entri berada di dalam folder tujuan dan cegah *decompression bomb*. | Uji arsip dengan entri path absolut, segmen direktori induk, dan *symlink*; pastikan semua entri tak sah ditolak tanpa menulis di luar folder kerja. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Path Traversal pada Tool Forensik (*Zip Slip / Archive Extraction Traversal*).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Alat forensik sering mengekstrak arsip artefak (`.zip`, `.tar.gz`, koleksi log, atau paket *triage*) dari host yang terkompromi. Jika nama berkas di dalam arsip mengandung jalur absolut, segmen direktori induk, atau *symlink*, ekstraksi tanpa validasi dapat menimpa berkas konfigurasi, skrip, atau kunci SSH di mesin kerja analis forensik.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import zipfile

   def ekstrak_artefak(path_zip: str, folder_tujuan: str):
       # Tidak aman: mengekstrak langsung tanpa validasi path, symlink, dan batas ukuran
       with zipfile.ZipFile(path_zip, "r") as zf:
           zf.extractall(folder_tujuan)
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import stat, zipfile
   from pathlib import Path

   MAX_TOTAL_BYTES = 50 * 1024 * 1024  # Batas total ekstraksi 50 MB

   def ekstrak_artefak_aman(path_zip: str, folder_tujuan: str):
       base = Path(folder_tujuan).resolve()
       base.mkdir(parents=True, exist_ok=True)
       total_written = 0

       with zipfile.ZipFile(path_zip, "r") as zf:
           for info in zf.infolist():
               # Tolak direktori kosong dan symlink (mode UNIX pada external_attr)
               if info.is_dir():
                   continue
               mode = info.external_attr >> 16
               if stat.S_ISLNK(mode):
                   raise ValueError(f"Symlink ditolak: {info.filename}")

               # Aman: kanonisasi target dan pastikan tetap berada di dalam base
               target = (base / info.filename).resolve()
               if not target.is_relative_to(base):
                   raise ValueError(f"Path keluar direktori tujuan: {info.filename}")

               target.parent.mkdir(parents=True, exist_ok=True)
               with zf.open(info, "r") as src, open(target, "wb") as dst:
                   while chunk := src.read(65536):
                       total_written += len(chunk)
                       if total_written > MAX_TOTAL_BYTES:
                           raise ValueError("Batas ukuran ekstraksi terlampaui")
                       dst.write(chunk)
   ```
   > [!TIP]
   > Jika menggunakan `tarfile` di Python 3.12+, gunakan parameter bawaan `tf.extractall(path=base, filter="data")` yang secara otomatis memblokir path traversal, *symlink* berbahaya, dan berkas perangkat (*device files*), tetap disertai pengecekan batas ukuran total.
5. **Prinsip perbaikan dan praktik terbaik:**
   - Selalu lakukan kanonisasi jalur (`Path.resolve()`) dan validasi `target.is_relative_to(base)` sebelum membuat atau menulis berkas apa pun dari arsip.
   - Tolak entri *symlink*, *hardlink*, FIFO, dan *device node* dari arsip bukti (atau cukup catat metadatanya di laporan tanpa mengekstraknya ke sistem berkas analis).
   - Terapkan batas jumlah berkas dan batas total byte hasil dekompresi untuk mencegah *zip bomb* (*decompression bomb*).
   - Jalankan ekstraksi di direktori sementara terisolasi (*ephemeral sandbox/container*) tanpa izin eksekusi (`noexec`).
6. **Checklist verifikasi/regresi:**
   - [ ] Uji ekstraksi arsip uji yang memiliki entri jalur absolut, jalur naik ke direktori induk, dan *symlink*; pastikan seluruhnya ditolak dengan galat terkendali.
   - [ ] Uji arsip berasio kompresi sangat tinggi dan pastikan proses berhenti tepat saat melampaui `MAX_TOTAL_BYTES`.
   - [ ] Pastikan tidak ada berkas yang tercipta di luar `folder_tujuan` setelah pengujian.
7. **Referensi standar:**
   - **CWE-22:** Improper Limitation of a Pathname to a Restricted Directory
   - **CWE-59:** Improper Link Resolution Before File Access ('Link Following')
   - **CWE-409:** Improper Handling of Highly Compressed Data (Data Amplification)

---

## 4. Deserialisasi Artefak

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Unsafe Artifact Deserialization** | `pickle.load(fp)` atau `yaml.load(fp, Loader=yaml.Loader)` pada berkas artefak | Gunakan format data murni (`json.load` / `yaml.safe_load`) + validasi skema ketat | Jangan pernah menggunakan deserializer objek native pada artefak, konfigurasi, atau *cache* yang berasal dari sistem yang dianalisis. | Pindai seluruh skrip forensik agar bebas dari `pickle.load(s)`, `yaml.load` tak aman, dan `marshal.load(s)`. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Deserialisasi Artefak Tidak Aman (*Insecure Deserialization of Forensic Artifacts*).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Dalam alur kerja forensik, tim sering mengumpulkan berkas status aplikasi, metadata *triage*, atau hasil ekspor antar-tool. Jika skrip analisis membaca berkas tersebut menggunakan deserializer yang mampu mengeksekusi konstruktor objek (seperti `pickle` atau `yaml.load` dengan *unsafe loader*), artefak yang berasal dari host terkompromi dapat menjalankan kode arbitrer pada mesin analis.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import yaml

   def muat_metadata_artefak(path_yaml: str) -> dict:
       # Tidak aman: Loader penuh dapat menginstansiasi objek Python arbitrer
       with open(path_yaml, "r", encoding="utf-8") as fp:
           return yaml.load(fp, Loader=yaml.Loader)
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import yaml

   ALLOWED_KEYS = {"hostname", "timestamp", "sha256", "collector_version"}

   def muat_metadata_artefak(path_yaml: str) -> dict:
       # Aman: gunakan safe_load yang hanya mem-parse tipe data dasar (str, int, list, dict)
       with open(path_yaml, "r", encoding="utf-8") as fp:
           data = yaml.safe_load(fp)
       if not isinstance(data, dict):
           raise ValueError("Metadata artefak harus berupa objek mapping")
       # Validasi allowlist key dan tipe nilai sederhana
       return {
           k: str(v)[:256]
           for k, v in data.items()
           if k in ALLOWED_KEYS and isinstance(v, (str, int))
       }
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Gunakan format pertukaran data murni (**JSON**, **NDJSON**, atau **YAML dengan `safe_load`**) di seluruh *pipeline* forensik.
   - Jangan pernah memanggil `pickle.load(s)` pada berkas bukti yang diambil dari server/endpoint lain—bahkan jika berkas tersebut berupa *cache* sesi aplikasi yang sedang diselidiki (inspeksi struktur biner secara statis di lingkungan terisolasi, bukan dengan menjalankannya).
   - Validasi skema (daftar bidang yang diizinkan, tipe data, dan panjang nilai) segera setelah *parsing*.
6. **Checklist verifikasi/regresi:**
   - [ ] Audit seluruh repositori *tooling* forensik untuk memastikan tidak ada `pickle.load`, `pickle.loads`, `marshal.loads`, atau `yaml.load` tanpa `SafeLoader`.
   - [ ] Uji fungsi pemuat metadata dengan tipe YAML/JSON tidak sesuai skema (mis. list, nilai bersarang dalam, atau tag objek tak dikenal) dan pastikan ditolak dengan aman.
   - [ ] Pastikan berkas bukti yang diinspeksi tidak pernah dieksekusi oleh interpreter bahasa pemrograman analis.
7. **Referensi standar:**
   - **CWE-502:** Deserialization of Untrusted Data
   - **OWASP Top 10 (2021):** A08:2021 – Software and Data Integrity Failures
   - **OWASP Cheat Sheet:** Deserialization Cheat Sheet

---

## 5. Validasi File Evidence

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Kurangnya Validasi File Evidence** | Langsung membuka berkas bukti tanpa cek integritas SHA-256, tipe nyata (*magic bytes*), batas ukuran, dan mode *read-only* | Buka mode *read-only*, verifikasi batas ukuran, cocokkan hash SHA-256 (*constant-time*), dan validasi *magic bytes* sebelum diproses | Jaga *chain of custody* dengan verifikasi hash kriptografis (SHA-256), jangan ubah bukti asli (*read-only*), serta validasi ukuran dan format nyata berkas sebelum diparsing. | Uji berkas bukti yang diubah 1 byte, berkas melebihi batas ukuran, dan berkas bertipe salah; pastikan semuanya terdeteksi dan bukti asli tetap utuh. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Validasi File Evidence yang Tidak Memadai (*Missing Integrity, Type, Size, & Read-Only Validation*).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Dalam investigasi insiden dan CTF Attack & Defense, memproses berkas bukti (*PCAP*, *disk image*, *memory dump*, *log bundle*) tanpa memverifikasi integritas dan format nyatanya menimbulkan dua risiko besar:
   - **Rusaknya integritas bukti (*chain of custody*):** Berkas yang tidak sengaja terbuka dalam mode tulis atau korup saat transfer menghasilkan kesimpulan investigasi yang salah.
   - **Keamanan & stabilitas *pipeline*:** Memproses berkas yang hanya dicek ekstensinya (bukan *magic bytes*) atau tanpa batas ukuran dapat memicu *crash* parser atau kehabisan memori/disk pada server analisis.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   def proses_pcap(path_file: str):
       # Tidak aman: hanya cek ekstensi, tanpa batas ukuran, tanpa verifikasi integritas SHA-256
       if not path_file.endswith(".pcap"):
           raise ValueError("Bukan file PCAP")
       with open(path_file, "r+b") as fp:  # Berisiko mengubah bukti asli!
           return fp.read()
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import hashlib, hmac
   from pathlib import Path

   MAX_EVIDENCE_BYTES = 100 * 1024 * 1024  # 100 MB
   PCAP_MAGICS = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"}

   def validasi_evidence_pcap(path_file: str, expected_sha256: str) -> Path:
       p = Path(path_file)
       if not p.is_file() or p.is_symlink():
           raise ValueError("Berkas bukti tidak valid")

       if p.stat().st_size > MAX_EVIDENCE_BYTES:
           raise ValueError("Ukuran berkas bukti melebihi batas")

       h = hashlib.sha256()
       # Aman: buka ketat dalam mode read-only ("rb"), cek magic bytes dan hitung SHA-256 streaming
       with p.open("rb") as fp:
           header = fp.read(4)
           if header not in PCAP_MAGICS:
               raise ValueError("Signature format PCAP tidak sesuai")
           h.update(header)
           while chunk := fp.read(65536):
               h.update(chunk)

       if not hmac.compare_digest(h.hexdigest(), expected_sha256.lower()):
           raise ValueError("Integritas berkas gagal: SHA-256 tidak cocok")
       return p
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Selalu buka berkas bukti asli dalam mode **read-only** (`"rb"`), simpan salinan kerja di direktori terpisah, dan gunakan izin berkas *read-only* (`chmod 0444`).
   - Hitung dan verifikasi hash **SHA-256** (hindari MD5/SHA-1) saat akuisisi maupun sebelum analisis dimulai untuk menjamin integritas bukti.
   - Verifikasi *magic bytes* (header biner) dan batas ukuran berkas sebelum menyerahkannya ke parser berat (seperti parser PCAP/PDF/ELF).
   - Catat log audit terpisah mengenai siapa, kapan, dan hash SHA-256 dari setiap bukti yang diproses.
6. **Checklist verifikasi/regresi:**
   - [ ] Uji pengubahan 1 byte pada berkas bukti tiruan dan pastikan verifikasi SHA-256 langsung menolak berkas tersebut.
   - [ ] Uji berkas teks biasa yang diberi ekstensi `.pcap` dan pastikan pengecekan *magic bytes* menolaknya.
   - [ ] Uji berkas bukti melebihi batas ukuran dan pastikan ditolak sebelum dibaca penuh ke memori.
   - [ ] Verifikasi hash SHA-256 berkas bukti asli sebelum dan sesudah proses analisis identik (tidak termodifikasi).
7. **Referensi standar:**
   - **CWE-354:** Improper Validation of Integrity Check Value
   - **CWE-400:** Uncontrolled Resource Consumption
   - **NIST SP 800-86:** Guide to Integrating Forensic Techniques into Incident Response

---

## 6. Sanitasi Output Laporan

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Output Laporan Tidak Disanitasi (HTML XSS & CSV Injection)** | `f"<td>{ua}</td>"` pada laporan HTML atau menulis nilai mentah ke CSV | Lakukan `html.escape()` + CSP ketat untuk laporan HTML; netralkan awalan formula (`=`, `+`, `-`, `@`) pada laporan CSV | Perlakukan setiap artefak yang ditampilkan di laporan (URL, User-Agent, nama berkas, payload log) sebagai data tidak terpercaya sesuai konteks format keluarannya. | Uji nilai artefak berisi karakter markup HTML dan awalan tanda `=`/`+`; pastikan laporan HTML merendernya sebagai teks polos dan CSV tidak dieksekusi sebagai formula. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Sanitasi Output Laporan Tidak Memadai (*Stored XSS pada Dashboard/Laporan HTML & CSV Formula Injection*).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Laporan insiden forensik sering menampilkan data mentah hasil tangkapan log—seperti *User-Agent*, URL permintaan, nama berkas, atau nama host—dalam bentuk laporan HTML/dashboard web atau berkas CSV/Excel. Tanpa sanitasi sesuai konteks keluaran, saat analis membuka laporan tersebut:
   - Pada **laporan HTML/dashboard**, markup tak ter-escape dapat memicu eksekusi skrip di peramban analis (XSS).
   - Pada **ekspor CSV/spreadsheet**, sel yang diawali karakter formula (`=`, `+`, `-`, `@`) dapat dievaluasi oleh aplikasi *spreadsheet* sebagai rumus dinamis.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import csv

   def buat_baris_html(ip: str, user_agent: str) -> str:
       # Tidak aman: data log mentah langsung masuk ke HTML laporan
       return f"<tr><td>{ip}</td><td>{user_agent}</td></tr>"

   def ekspor_csv(path: str, baris_list: list[tuple[str, str]]):
       with open(path, "w", newline="", encoding="utf-8") as fp:
           writer = csv.writer(fp)
           # Tidak aman: sel yang diawali =, +, -, @ tidak dinetralkan
           writer.writerows(baris_list)
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import csv, html

   FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

   def buat_baris_html_aman(ip: str, user_agent: str) -> str:
       # Aman: HTML escaping penuh pada setiap nilai artefak
       return f"<tr><td>{html.escape(ip, quote=True)}</td><td>{html.escape(user_agent, quote=True)}</td></tr>"

   def sanitasi_sel_csv(nilai: str) -> str:
       # Aman: hapus baris baru dan netralkan karakter pemicu formula spreadsheet
       bersih = nilai.replace("\r", " ").replace("\n", " ")
       if bersih.startswith(FORMULA_PREFIXES):
           return "'" + bersih
       return bersih

   def ekspor_csv_aman(path: str, baris_list: list[tuple[str, str]]):
       with open(path, "w", newline="", encoding="utf-8") as fp:
           writer = csv.writer(fp, quoting=csv.QUOTE_ALL)
           for ip, ua in baris_list:
               writer.writerow([sanitasi_sel_csv(ip), sanitasi_sel_csv(ua)])
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - **Laporan HTML / Dashboard SIEM:** Gunakan *template engine* dengan *auto-escaping* aktif (Jinja2/React) dan sertakan header `Content-Security-Policy: default-src 'none'; style-src 'self'` (atau tag `<meta http-equiv="Content-Security-Policy" ...>` pada laporan HTML statis).
   - **Laporan CSV / Excel:** Netralkan sel yang diawali `=`, `+`, `-`, `@`, `\t`, atau `\r` dengan prefiks tanda kutip tunggal (`'`) atau awalan aman sesuai standar *spreadsheet* tim, dan aktifkan `quoting=csv.QUOTE_ALL`.
   - **Laporan Terminal (CLI):** Bersihkan urutan *ANSI escape* (`\x1b[...]`) sebelum mencetak isi artefak ke terminal analis.
   - Gunakan *defanging* pada indikator berbahaya (misalnya mengubah skema URL atau titik domain pada tampilan laporan) agar analis tidak tidak sengaja mengklik tautan berbahaya.
6. **Checklist verifikasi/regresi:**
   - [ ] Uji pembuatan laporan HTML dengan nilai log berisi karakter `<`, `>`, `"`, dan `'`; pastikan seluruhnya tampil sebagai teks biasa yang ter-encode di sumber HTML.
   - [ ] Verifikasi laporan HTML statis/dashboard menyertakan kebijakan `Content-Security-Policy` yang memblokir skrip inline.
   - [ ] Uji ekspor CSV dengan sel yang diawali `=`, `+`, `-`, dan `@`; pastikan keluaran CSV sudah ternetralisasi dan tidak diinterpretasikan sebagai formula saat dibuka di *spreadsheet*.
   - [ ] Pastikan indikator URL/domain dalam laporan di-*defang* bila laporan bersifat teks klikabel.
7. **Referensi standar:**
   - **CWE-79:** Improper Neutralization of Input During Web Page Generation (XSS)
   - **CWE-1236:** Improper Neutralization of Formula Elements in a CSV File
   - **OWASP:** CSV Injection & Cross Site Scripting Prevention Cheat Sheets
