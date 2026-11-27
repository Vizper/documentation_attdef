# Panduan Secure Coding: Web Exploitation (CTF Attack & Defense)

> [!NOTE]
> Dokumen ini disusun khusus untuk pelatihan **CTF Attack & Defense** dengan fokus pada **pencegahan, perbaikan kode (*patching*), dan verifikasi regresi** bagi pengembang junior. Seluruh contoh bersifat edukatif, minimal, dan tidak menyertakan *payload* eksploitasi siap pakai.

## Daftar Isi

1. [SQL Injection (SQLi)](#1-sql-injection-sqli)
2. [Cross-Site Scripting (XSS)](#2-cross-site-scripting-xss)
3. [Cross-Site Request Forgery (CSRF)](#3-cross-site-request-forgery-csrf)
4. [Server-Side Request Forgery (SSRF)](#4-server-side-request-forgery-ssrf)
5. [Insecure Direct Object Reference (IDOR)](#5-insecure-direct-object-reference-idor)
6. [Command Injection (OS Command Injection)](#6-command-injection-os-command-injection)
7. [Path Traversal](#7-path-traversal)
8. [File Upload (Unrestricted File Upload)](#8-file-upload-unrestricted-file-upload)
9. [Insecure Deserialization](#9-insecure-deserialization)
10. [XML External Entity (XXE)](#10-xml-external-entity-xxe)
11. [Kelemahan Manajemen JWT & Sesi](#11-kelemahan-manajemen-jwt--sesi)
12. [Misconfigurasi CORS](#12-misconfigurasi-cors-cross-origin-resource-sharing)
13. [Race Condition (TOCTOU)](#13-race-condition-toctou)
14. [Template Injection (SSTI)](#14-template-injection-server-side-template-injection--ssti)

---

## 1. SQL Injection (SQLi)

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **SQL Injection** | `cur.execute(f"SELECT * FROM users WHERE username='{u}'")` | `cur.execute("SELECT * FROM users WHERE username=?", (u,))` | Pisahkan struktur kueri SQL dari data masukan pengguna menggunakan *parameterized query*. | Pastikan tidak ada interpolasi/penggabungan string pada kueri SQL; uji karakter kutip agar diperlakukan sebagai teks biasa. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** SQL Injection (Injeksi SQL).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Jika masukan pengguna digabungkan langsung ke dalam perintah SQL, masukan tersebut dapat mengubah struktur logika kueri. Dari sisi pertahanan, ini berisiko menyebabkan kebocoran seluruh isi basis data, melewati proses autentikasi, hingga pengubahan atau penghapusan data layanan (*data integrity & confidentiality loss*).
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   def cari_pengguna(conn, username):
       cur = conn.cursor()
       # Tidak aman: menggabungkan masukan langsung ke string kueri
       query = f"SELECT id, username FROM users WHERE username = '{username}'"
       return cur.execute(query).fetchone()
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   def cari_pengguna(conn, username):
       cur = conn.cursor()
       # Aman: menggunakan placeholder / parameterized query
       query = "SELECT id, username FROM users WHERE username = ?"
       return cur.execute(query, (username,)).fetchone()
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Selalu gunakan *Parameterized Queries* (*Prepared Statements*) atau ORM dengan *query binding*.
   - Jika bagian kueri tidak bisa diparameterisasi (misalnya nama kolom untuk `ORDER BY`), gunakan *allowlist* ketat di sisi server.
   - Terapkan prinsip *Least Privilege* pada akun basis data aplikasi (hanya beri izin `SELECT`/`INSERT`/`UPDATE` yang memang diperlukan).
   - Jangan tampilkan pesan galat (*error stack trace*) basis data secara mentah ke pengguna.
6. **Checklist verifikasi/regresi:**
   - [ ] Audit seluruh pemanggilan `execute()`, `raw()`, atau fungsi kueri SQL agar bebas dari *f-string*, `%`, `.format()`, dan operator `+`.
   - [ ] Uji input dengan karakter khusus (seperti tanda kutip tunggal/ganda) dan pastikan tidak muncul galat sintaks SQL serta perilaku kueri tetap normal.
   - [ ] Pastikan akun DB aplikasi tidak memiliki hak administratif atau akses lintas skema yang tidak perlu.
7. **Referensi standar:**
   - **CWE-89:** Improper Neutralization of Special Elements used in an SQL Command
   - **OWASP Top 10 (2021):** A03:2021 – Injection
   - **OWASP Cheat Sheet:** SQL Injection Prevention Cheat Sheet

---

## 2. Cross-Site Scripting (XSS)

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Cross-Site Scripting (XSS)** | `return f"<p>Hasil: {q}</p>"` | `return f"<p>Hasil: {escape(q)}</p>"` | Lakukan *context-aware output encoding* pada setiap data yang dirender ke HTML/JS dan aktifkan CSP. | Pastikan karakter markup HTML muncul sebagai teks biasa (ter-encode) pada sumber halaman dan header CSP aktif. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Cross-Site Scripting (XSS) – mencakup Reflected, Stored, dan DOM-based XSS.
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Aplikasi yang menampilkan data tak terpercaya langsung ke peramban memungkinkan skrip tak sah berjalan dalam konteks sesi pengguna lain. Dampaknya meliputi pembajakan sesi (*session hijacking*), pengubahan tampilan halaman, hingga tindakan tidak sah atas nama korban (termasuk admin).
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   @app.route("/cari")
   def cari():
       q = request.args.get("q", "")
       # Tidak aman: data pengguna langsung dimasukkan ke HTML mentah
       return f"<p>Hasil pencarian untuk: {q}</p>"
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   from markupsafe import escape

   @app.route("/cari")
   def cari():
       q = request.args.get("q", "")
       # Aman: melakukan HTML escaping sebelum dirender
       return f"<p>Hasil pencarian untuk: {escape(q)}</p>"
   ```
   > [!TIP]
   > Lebih disarankan lagi menggunakan file template standar seperti `render_template("cari.html", q=q)` yang memiliki fitur *auto-escaping* aktif secara bawaan.
5. **Prinsip perbaikan dan praktik terbaik:**
   - Gunakan *template engine* modern dengan *auto-escaping* aktif dan hindari menonaktifkannya (misalnya hindari filter `|safe` untuk data pengguna).
   - Di sisi frontend (JavaScript), gunakan `textContent` bukan `innerHTML`.
   - Jika benar-benar harus menerima format kaya (*rich text*), lakukan sanitasi HTML dengan pustaka tepercaya berbasis *allowlist* (misalnya DOMPurify / Bleach).
   - Terapkan header `Content-Security-Policy` (CSP) yang ketat dan atribut `HttpOnly` pada cookie sesi sebagai pertahanan berlapis (*defense in depth*).
6. **Checklist verifikasi/regresi:**
   - [ ] Uji input yang mengandung karakter tanda kurung sudut (`<`, `>`) dan tanda kutip, lalu periksa *View Source* bahwa semuanya ter-encode menjadi entitas HTML (`&lt;`, `&gt;`, dll.).
   - [ ] Pastikan tidak ada penggunaan `innerHTML`, `document.write`, atau filter penonaktif *escaping* pada data pengguna.
   - [ ] Verifikasi respons HTTP menyertakan header `Content-Security-Policy` yang membatasi sumber skrip.
7. **Referensi standar:**
   - **CWE-79:** Improper Neutralization of Input During Web Page Generation
   - **OWASP Top 10 (2021):** A03:2021 – Injection
   - **OWASP Cheat Sheet:** Cross Site Scripting Prevention Cheat Sheet

---

## 3. Cross-Site Request Forgery (CSRF)

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **CSRF** | `@app.post("/ubah-email")` hanya mengecek `session["uid"]` | Validasi token anti-CSRF + cookie `SameSite=Lax/Strict` | Pastikan setiap permintaan pengubah status (*state-changing*) membawa token rahasia unik yang terikat pada sesi pengguna. | Kirim permintaan POST tanpa/dengan token CSRF salah dan pastikan server menolak (HTTP 400/403). |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Cross-Site Request Forgery (CSRF).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Peramban secara otomatis mengirimkan cookie sesi pada permintaan lintas situs. Tanpa verifikasi keaslian permintaan, situs eksternal dapat memicu pengguna yang sedang login untuk tanpa sadar menjalankan aksi penting (seperti mengubah kata sandi, email, atau melakukan transaksi).
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   @app.post("/ubah-email")
   def ubah_email():
       if "user_id" not in session:
           abort(401)
       # Tidak aman: tidak ada verifikasi token CSRF
       email_baru = request.form["email"]
       simpan_email(session["user_id"], email_baru)
       return "Email diperbarui"
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import hmac
   from flask import abort, request, session

   app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

   @app.post("/ubah-email")
   def ubah_email():
       if "user_id" not in session:
           abort(401)
       token_form = request.form.get("csrf_token", "")
       token_sesi = session.get("csrf_token", "")
       # Aman: validasi token CSRF dengan perbandingan waktu konstan
       if not token_sesi or not hmac.compare_digest(token_form, token_sesi):
           abort(403)
       simpan_email(session["user_id"], request.form["email"])
       return "Email diperbarui"
   ```
   > [!TIP]
   > Dalam praktik produksi, gunakan pustaka bawaan framework seperti `Flask-WTF` / `CSRFProtect`.
5. **Prinsip perbaikan dan praktik terbaik:**
   - Terapkan pola *Synchronizer Token* (token CSRF acak kriptografis per sesi/formulir) untuk seluruh endpoint pengubah status (`POST`, `PUT`, `PATCH`, `DELETE`).
   - Jangan pernah menggunakan metode `GET` untuk operasi yang mengubah data.
   - Atur atribut cookie sesi dengan `SameSite=Lax` atau `SameSite=Strict`.
   - Untuk API berbasis JSON, verifikasi juga header `Origin`/`Referer` atau gunakan autentikasi berbasis header (bukan cookie otomatis).
6. **Checklist verifikasi/regresi:**
   - [ ] Pastikan permintaan pengubah status tanpa token CSRF ditolak dengan kode 400/403.
   - [ ] Pastikan permintaan dengan token CSRF tidak cocok atau kedaluwarsa ditolak.
   - [ ] Verifikasi atribut `SameSite` terpasang pada header `Set-Cookie` sesi.
   - [ ] Pastikan tidak ada operasi pengubahan data yang dapat diakses melalui metode `GET`.
7. **Referensi standar:**
   - **CWE-352:** Cross-Site Request Forgery (CSRF)
   - **OWASP Top 10 (2021):** A01:2021 – Broken Access Control
   - **OWASP Cheat Sheet:** Cross-Site Request Forgery Prevention Cheat Sheet

---

## 4. Server-Side Request Forgery (SSRF)

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **SSRF** | `requests.get(request.args["url"])` | Validasi skema, *allowlist* domain, blokir IP privat/loopback, matikan redirect | Jangan izinkan server mengambil URL sewenang-wenang dari pengguna; batasi tujuan ke daftar layanan tepercaya dan blokir jaringan internal. | Uji permintaan menuju alamat loopback/privat dan pastikan aplikasi langsung menolak sebelum koneksi jaringan dibuat. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Server-Side Request Forgery (SSRF).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Server bertindak sebagai perantara yang dapat mengakses jaringan internal, layanan lokal (*localhost*), atau layanan metadata infrastruktur yang tidak terbuka ke internet publik. Celah ini dapat membocorkan kredensial layanan internal maupun memetakan topologi jaringan pertahanan.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import requests

   @app.get("/pratinjau")
   def pratinjau():
       url = request.args.get("url", "")
       # Tidak aman: server langsung mengakses URL apa pun dari pengguna
       resp = requests.get(url, timeout=5)
       return resp.text
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import ipaddress, socket
   from urllib.parse import urlparse
   import requests

   ALLOWED_HOSTS = {"api.mitra-resmi.example"}

   def url_aman(url: str) -> bool:
       parsed = urlparse(url)
       if parsed.scheme not in {"http", "https"} or parsed.hostname not in ALLOWED_HOSTS:
           return False
       # Pastikan hasil resolusi DNS bukan IP internal/privat/loopback
       for info in socket.getaddrinfo(parsed.hostname, None):
           ip = ipaddress.ip_address(info[4][0])
           if not ip.is_global:
               return False
       return True

   @app.get("/pratinjau")
   def pratinjau():
       url = request.args.get("url", "")
       if not url_aman(url):
           abort(400)
       # Aman: redirect dimatikan agar tidak dialihkan ke jaringan internal
       resp = requests.get(url, timeout=3, allow_redirects=False)
       return resp.text
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Gunakan *allowlist* domain/endpoint tujuan jika daftar target terbatas (jauh lebih kuat daripada *blocklist*).
   - Batasi protokol hanya ke `http` dan `https`.
   - Validasi alamat IP hasil resolusi DNS untuk menolak seluruh alamat non-publik (*loopback*, privat RFC 1918, *link-local*, multicast).
   - Matikan *HTTP redirect* otomatis (`allow_redirects=False`), atau validasi ulang setiap tujuan *redirect*.
   - Terapkan segmentasi jaringan (*egress firewall*) di level sistem/kontainer agar server web memang tidak bisa menghubungi layanan internal sensitif.
6. **Checklist verifikasi/regresi:**
   - [ ] Uji URL dengan skema selain `http`/`https` dan pastikan ditolak.
   - [ ] Uji domain di luar *allowlist* serta alamat jaringan internal/loopback dan pastikan tidak ada koneksi keluar yang terjadi.
   - [ ] Pastikan respons *HTTP redirect* (301/302) tidak diikuti secara otomatis tanpa validasi ulang.
   - [ ] Verifikasi batas *timeout* dan ukuran respons agar tidak memicu kelelahan sumber daya (*DoS*).
7. **Referensi standar:**
   - **CWE-918:** Server-Side Request Forgery (SSRF)
   - **OWASP Top 10 (2021):** A10:2021 – Server-Side Request Forgery
   - **OWASP Cheat Sheet:** Server Side Request Forgery Prevention Cheat Sheet

---

## 5. Insecure Direct Object Reference (IDOR)

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **IDOR** | `SELECT * FROM dokumen WHERE id=?` (tanpa cek pemilik) | `SELECT * FROM dokumen WHERE id=? AND owner_id=?` | Selalu periksa otorisasi kepemilikan objek di sisi server menggunakan identitas sesi terautentikasi pada setiap permintaan. | Login sebagai Pengguna A, minta ID objek milik Pengguna B, dan pastikan server mengembalikan 403/404. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Insecure Direct Object Reference (IDOR) / Broken Object Level Authorization (BOLA).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Aplikasi hanya memverifikasi bahwa pengguna sudah login, tetapi lupa memeriksa apakah pengguna tersebut *berhak* mengakses atau mengubah data dengan ID tertentu. Dalam skenario CTF Attack & Defense maupun produksi, celah ini memungkinkan siapa pun membaca, mengubah, atau menghapus data milik pengguna lain cukup dengan mengganti angka pengenal pada URL atau parameter.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   @app.get("/api/dokumen/<int:doc_id>")
   def lihat_dokumen(doc_id):
       if "user_id" not in session:
           abort(401)
       # Tidak aman: tidak memeriksa apakah dokumen milik user yang sedang login
       doc = db.execute("SELECT id, isi FROM dokumen WHERE id = ?", (doc_id,)).fetchone()
       return jsonify(dict(doc)) if doc else ("Tidak ditemukan", 404)
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   @app.get("/api/dokumen/<int:doc_id>")
   def lihat_dokumen(doc_id):
       if "user_id" not in session:
           abort(401)
       # Aman: ikat kueri langsung dengan owner_id dari sesi di server
       doc = db.execute(
           "SELECT id, isi FROM dokumen WHERE id = ? AND owner_id = ?",
           (doc_id, session["user_id"]),
       ).fetchone()
       if not doc:
           abort(404)
       return jsonify(dict(doc))
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Lakukan pengecekan otorisasi tingkat objek (*object-level authorization*) pada **setiap** endpoint baca, ubah, dan hapus.
   - Ambil identitas pengguna hanya dari konteks sesi/token tepercaya di server, bukan dari parameter formulir/URL seperti `user_id`.
   - Gunakan UUID acak sebagai pelapis tambahan (bukan pengganti cek otorisasi) agar pengenal tidak mudah ditebak.
   - Terapkan kontrol akses terpusat (*middleware/policy*) agar tidak ada endpoint yang terlewat.
6. **Checklist verifikasi/regresi:**
   - [ ] Buat pengujian otomatis dengan dua akun berbeda (Pengguna A & Pengguna B); pastikan A tidak bisa melihat, mengubah, atau menghapus sumber daya B.
   - [ ] Periksa endpoint `POST`/`PUT`/`DELETE` selain `GET` (misalnya pembaruan profil, unduh berkas, hapus komentar).
   - [ ] Pastikan aplikasi mengabaikan field `owner_id` atau `user_id` jika dikirim pengguna lewat body permintaan.
7. **Referensi standar:**
   - **CWE-639:** Authorization Bypass Through User-Controlled Key
   - **OWASP Top 10 (2021):** A01:2021 – Broken Access Control
   - **OWASP API Security Top 10 (2023):** API1:2023 – Broken Object Level Authorization

---

## 6. Command Injection (OS Command Injection)

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Command Injection** | `subprocess.run(f"ping -c 1 {host}", shell=True)` | Validasi format `host` + `subprocess.run(["ping", "-c", "1", "--", ip], shell=False)` | Hindari memanggil shell OS; gunakan API bahasa pemrograman bawaan atau jalankan argumen terpisah (`shell=False`) dengan validasi *allowlist* ketat. | Uji masukan yang mengandung pemisah perintah atau spasi dan pastikan ditolak validasi serta tidak dieksekusi oleh shell. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** OS Command Injection (Injeksi Perintah Sistem Operasi).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Mengirim masukan pengguna ke interpreter shell OS memungkinkan masukan tersebut ditafsirkan sebagai perintah sistem tambahan. Akibatnya adalah eksekusi kode jarak jauh (*Remote Code Execution*) penuh dengan hak akses proses aplikasi, sehingga seluruh server atau kontainer dapat dikuasai.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import subprocess

   @app.get("/cek-host")
   def cek_host():
       host = request.args.get("host", "")
       # Tidak aman: menggabungkan input ke string perintah dengan shell=True
       hasil = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)
       return hasil.stdout
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import ipaddress, subprocess

   @app.get("/cek-host")
   def cek_host():
       host = request.args.get("host", "")
       # Aman: validasi ketat bahwa masukan benar-benar alamat IP yang sah
       try:
           ip = str(ipaddress.ip_address(host))
       except ValueError:
           abort(400)
       # Aman: daftar argumen terpisah tanpa shell interpreter (shell=False)
       hasil = subprocess.run(
           ["ping", "-c", "1", "--", ip],
           shell=False,
           capture_output=True,
           text=True,
           timeout=5,
       )
       return hasil.stdout
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - **Pilihan terbaik:** Hindari pemanggilan perintah sistem sama sekali; gunakan pustaka bawaan bahasa (misalnya modul `socket`, `shutil`, `os.path`).
   - Jika perintah eksternal wajib dijalankan, selalu gunakan daftar argumen dengan `shell=False` dan tambahkan pemisah opsi (`--`) sebelum argumen data.
   - Validasi seluruh masukan secara ketat menggunakan *allowlist* pola/tipe data (misalnya parser IP atau regex alfanumerik terbatas).
   - Jalankan aplikasi dengan pengguna sistem berhak akses minimal (*non-root*).
6. **Checklist verifikasi/regresi:**
   - [ ] Audit kode untuk menghilangkan `os.system`, `os.popen`, dan `subprocess.*(..., shell=True)`.
   - [ ] Uji masukan dengan metakarakter shell (tanda titik koma, pipa, spasi, tanda kutip) dan pastikan ditolak pada tahap validasi (HTTP 400).
   - [ ] Uji masukan yang diawali tanda hubung (`-`) agar tidak disalahartikan sebagai *flag* opsi perintah.
7. **Referensi standar:**
   - **CWE-78:** Improper Neutralization of Special Elements used in an OS Command
   - **OWASP Top 10 (2021):** A03:2021 – Injection
   - **OWASP Cheat Sheet:** OS Command Injection Defense Cheat Sheet

---

## 7. Path Traversal

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Path Traversal** | `send_file(os.path.join("files", nama))` | Kanonisasi path dengan `resolve()` lalu pastikan `target.is_relative_to(BASE_DIR)` | Jangan gabungkan nama berkas dari pengguna langsung ke jalur sistem; lakukan kanonisasi jalur dan pastikan hasilnya tetap di dalam direktori dasar yang diizinkan. | Uji nama berkas yang berisi pemisah direktori atau segmen induk dan pastikan server menolak (400/403/404). |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Path Traversal (Directory Traversal).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Masukan yang mengandung urutan penelusuran direktori dapat keluar dari folder tujuan dan mengakses berkas sensitif di sistem (seperti berkas konfigurasi, kunci rahasia, atau kode sumber aplikasi). Jika terjadi pada operasi tulis, penyerang dapat menimpa berkas penting sistem.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import os
   from flask import request, send_file

   @app.get("/unduh")
   def unduh():
       nama = request.args.get("file", "")
       # Tidak aman: penggabungan path tanpa validasi batas direktori
       return send_file(os.path.join("/srv/app/uploads", nama))
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   from pathlib import Path
   from flask import abort, request, send_file

   BASE_DIR = Path("/srv/app/uploads").resolve()

   @app.get("/unduh")
   def unduh():
       nama = request.args.get("file", "")
       # Hanya izinkan nama berkas tunggal tanpa pemisah jalur
       if Path(nama).name != nama:
           abort(400)
       target = (BASE_DIR / nama).resolve()
       # Aman: pastikan path absolut final tetap berada di dalam BASE_DIR
       if not target.is_relative_to(BASE_DIR) or not target.is_file():
           abort(404)
       return send_file(target, as_attachment=True)
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - **Pendekatan teraman:** Jangan gunakan nama berkas langsung dari pengguna; petakan pengenal aman (ID/UUID dari basis data) ke lokasi berkas sebenarnya di server.
   - Selalu lakukan kanonisasi jalur (*canonicalization* dengan `Path.resolve()`) sebelum memverifikasi bahwa jalur berada di dalam direktori induk (`is_relative_to`).
   - Tolak nama berkas yang mengandung pemisah jalur (`/` atau `\`), *null byte*, atau tautan simbolik (*symlink*) yang mengarah keluar direktori.
6. **Checklist verifikasi/regresi:**
   - [ ] Uji permintaan dengan karakter pemisah direktori, segmen navigasi induk, serta versi URL-encoded-nya; pastikan semuanya ditolak.
   - [ ] Pastikan *symlink* di dalam folder unggahan tidak mengarah ke luar `BASE_DIR`.
   - [ ] Pastikan direktori penyimpanan berkas terpisah dari kode sumber dan berkas konfigurasi aplikasi.
7. **Referensi standar:**
   - **CWE-22:** Improper Limitation of a Pathname to a Restricted Directory
   - **OWASP Top 10 (2021):** A01:2021 – Broken Access Control
   - **OWASP Cheat Sheet:** Input Validation & File Handling

---

## 8. File Upload (Unrestricted File Upload)

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Unrestricted File Upload** | `f.save(f"static/{f.filename}")` | Validasi ukuran, *allowlist* ekstensi & isi berkas (*magic bytes*), ganti nama dengan UUID, simpan di luar direktori eksekusi | Perlakukan setiap berkas unggahan sebagai data tak terpercaya: batasi tipe & ukuran, verifikasi konten nyata, acak nama, dan isolasi lokasi penyimpanannya. | Uji unggahan ekstensi tak diizinkan, berkas berukuran melebihi batas, dan berkas berekstensi gambar namun isinya bukan gambar; pastikan semua ditolak. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Unrestricted File Upload (Unggah Berkas Tidak Terbatas).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Mengizinkan pengguna mengunggah berkas dengan nama dan tipe sewenang-wenang ke direktori publik dapat memicu eksekusi skrip di server, penyisipan skrip di peramban (seperti melalui HTML/SVG), penimpaan berkas penting, atau pemenuhan kapasitas penyimpanan (*disk exhaustion*).
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   @app.post("/unggah")
   def unggah():
       f = request.files["berkas"]
       # Tidak aman: tanpa validasi tipe/ukuran dan memakai nama asli di folder publik
       f.save(f"static/uploads/{f.filename}")
       return "Berhasil diunggah"
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import uuid
   from pathlib import Path
   from PIL import Image, UnidentifiedImageError

   UPLOAD_DIR = Path("/srv/storage/avatar").resolve()  # Di luar direktori kode/webroot
   ALLOWED_FORMATS = {"PNG": ".png", "JPEG": ".jpg"}
   app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # Maksimum 2 MB

   @app.post("/unggah")
   def unggah():
       f = request.files.get("berkas")
       if not f:
           abort(400)
       try:
           # Aman: verifikasi dan proses ulang isi berkas gambar secara nyata
           img = Image.open(f.stream)
           img.verify()
           if img.format not in ALLOWED_FORMATS:
               abort(400)
           f.stream.seek(0)
           img = Image.open(f.stream)
       except UnidentifiedImageError:
           abort(400)

       # Aman: buat nama acak dan simpan dengan ekstensi dari allowlist
       nama_aman = f"{uuid.uuid4().hex}{ALLOWED_FORMATS[img.format]}"
       img.save(UPLOAD_DIR / nama_aman)
       return {"id": nama_aman}
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Tetapkan batas ukuran berkas (*max file size*) di konfigurasi server web dan aplikasi.
   - Jangan hanya percaya ekstensi atau header `Content-Type` dari klien; periksa isi berkas sebenarnya (*magic bytes*) dan bila berupa gambar, lakukan *re-encoding*.
   - Ganti nama berkas menggunakan pengenal acak (UUID) agar tidak terjadi tabrakan nama atau *path traversal*.
   - Simpan berkas di luar *webroot* (atau di *object storage* terpisah) tanpa izin eksekusi (`chmod` non-executable).
   - Saat menyajikan berkas unduhan, tambahkan header `X-Content-Type-Options: nosniff` dan `Content-Disposition: attachment`.
6. **Checklist verifikasi/regresi:**
   - [ ] Uji unggahan berkas dengan ekstensi skrip/HTML/SVG dan pastikan ditolak.
   - [ ] Uji berkas teks biasa yang diubah ekstensinya menjadi `.png` dan pastikan verifikasi isi menolaknya.
   - [ ] Uji berkas melebihi batas ukuran dan pastikan ditolak (HTTP 413).
   - [ ] Verifikasi direktori penyimpanan tidak dapat mengeksekusi skrip dan berkas tersimpan dengan nama acak.
7. **Referensi standar:**
   - **CWE-434:** Unrestricted Upload of File with Dangerous Type
   - **OWASP Top 10 (2021):** A04:2021 – Insecure Design / A05:2021 – Security Misconfiguration
   - **OWASP Cheat Sheet:** File Upload Cheat Sheet

---

## 9. Insecure Deserialization

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Insecure Deserialization** | `data = pickle.loads(raw_bytes)` | `data = json.loads(raw_text)` + validasi skema & tanda tangan HMAC | Jangan pernah mendeserialisasi objek biner/native dari sumber tak terpercaya; gunakan format data murni (JSON) disertai validasi skema dan verifikasi integritas. | Audit kode agar bebas dari deserializer tidak aman pada input eksternal; uji data tak sesuai skema dan pastikan ditolak. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Insecure Deserialization (Deserialisasi Tidak Aman).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Format serialisasi objek bawaan bahasa pemrograman (seperti `pickle` di Python, `unserialize` di PHP, atau `ObjectInputStream` di Java) dapat merekonstruksi kelas dan memicu kode saat proses pembacaan berlangsung. Jika data berasal dari klien (misalnya cookie, token, atau parameter), hal ini dapat menyebabkan pengubahan alur aplikasi, eskalasi hak akses, hingga eksekusi kode arbitrer di server.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import base64, pickle

   @app.get("/preferensi")
   def muat_preferensi():
       cookie = request.cookies.get("pref", "")
       # Tidak aman: mendeserialisasi data biner dari klien dengan pickle
       pref = pickle.loads(base64.b64decode(cookie))
       return {"tema": pref.get("tema", "terang")}
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   from itsdangerous import URLSafeSerializer, BadSignature

   serializer = URLSafeSerializer(app.secret_key, salt="preferensi")
   TEMA_VALID = {"terang", "gelap"}

   @app.get("/preferensi")
   def muat_preferensi():
       cookie = request.cookies.get("pref", "")
       try:
           # Aman: menggunakan JSON bertanda tangan kriptografis (bukan pickle)
           pref = serializer.loads(cookie)
       except BadSignature:
           return {"tema": "terang"}

       tema = pref.get("tema") if isinstance(pref, dict) else "terang"
       return {"tema": tema if tema in TEMA_VALID else "terang"}
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Ganti serialisasi objek native (`pickle`, `yaml.load` tak aman, `marshal`) dengan format data sederhana tanpa eksekusi tipe objek seperti JSON.
   - Jika data terstruktur harus disimpan di sisi klien, lindungi integritasnya dengan tanda tangan kriptografis (HMAC / `itsdangerous`) atau simpan state sepenuhnya di sisi server.
   - Terapkan validasi skema ketat terhadap tipe data dan nilai bidang setelah proses *parsing*.
   - Jika menggunakan YAML, selalu gunakan `yaml.safe_load()`.
6. **Checklist verifikasi/regresi:**
   - [ ] Pindai seluruh basis kode untuk memastikan tidak ada `pickle.loads`, `yaml.load` (tanpa `SafeLoader`), atau deserializer native lain yang menerima masukan eksternal.
   - [ ] Uji modifikasi satu karakter pada data/cookie bertanda tangan dan pastikan server menolaknya.
   - [ ] Uji input JSON dengan tipe data tak terduga (misalnya list/objek alih-alih string) dan pastikan validasi skema menanganinya dengan aman.
7. **Referensi standar:**
   - **CWE-502:** Deserialization of Untrusted Data
   - **OWASP Top 10 (2021):** A08:2021 – Software and Data Integrity Failures
   - **OWASP Cheat Sheet:** Deserialization Cheat Sheet

---

## 10. XML External Entity (XXE)

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **XXE** | `etree.fromstring(xml_data, XMLParser(resolve_entities=True))` | Gunakan `defusedxml` atau matikan DTD & resolusi entitas eksternal | Nonaktifkan pemrosesan DTD (*Document Type Definition*) dan resolusi entitas eksternal pada seluruh parser XML, atau beralih ke JSON. | Uji dokumen XML yang memuat deklarasi `DOCTYPE`/entitas eksternal dan pastikan parser menolaknya tanpa mengakses berkas lokal atau jaringan. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** XML External Entity (XXE) Injection.
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Parser XML yang mengizinkan deklarasi DTD dan entitas eksternal dapat diperintahkan membaca berkas lokal di server, memicu permintaan jaringan internal (SSRF), atau menghabiskan memori CPU melalui ekspansi entitas berulang (*Billion Laughs / DoS*).
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   from lxml import etree

   @app.post("/impor-xml")
   def impor_xml():
       # Tidak aman: mengizinkan resolusi entitas eksternal dan DTD
       parser = etree.XMLParser(resolve_entities=True, load_dtd=True)
       root = etree.fromstring(request.data, parser=parser)
       return {"judul": root.findtext("judul", "")}
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   from defusedxml import ElementTree as SafeET
   from defusedxml import DefusedXmlException

   @app.post("/impor-xml")
   def impor_xml():
       try:
           # Aman: defusedxml memblokir DTD, entitas eksternal, dan ekspansi berbahaya
           root = SafeET.fromstring(request.data)
       except (DefusedXmlException, SafeET.ParseError):
           abort(400)
       return {"judul": root.findtext("judul", "")}
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Gunakan format data yang lebih sederhana seperti JSON apabila XML tidak benar-benar diperlukan.
   - Jika wajib memproses XML (termasuk format berbasis XML seperti SVG, DOCX, XLSX), gunakan pustaka aman seperti `defusedxml` atau nonaktifkan secara eksplisit `resolve_entities`, `load_dtd`, dan akses jaringan (`no_network=True`).
   - Pastikan pembaruan pustaka parser XML dan validasi ukuran berkas masukan.
6. **Checklist verifikasi/regresi:**
   - [ ] Audit seluruh penggunaan parser XML (termasuk pada fitur unggah SVG atau impor dokumen) agar menonaktifkan DTD dan entitas eksternal.
   - [ ] Uji kiriman XML yang mengandung deklarasi `DOCTYPE` dan pastikan ditolak dengan HTTP 400.
   - [ ] Verifikasi tidak ada pembacaan berkas sistem atau koneksi jaringan keluar yang terjadi saat proses *parsing* XML.
7. **Referensi standar:**
   - **CWE-611:** Improper Restriction of XML External Entity Reference
   - **OWASP Top 10 (2021):** A05:2021 – Security Misconfiguration
   - **OWASP Cheat Sheet:** XML External Entity Prevention Cheat Sheet

---

## 11. Kelemahan Manajemen JWT & Sesi

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **JWT / Session Flaws** | `jwt.decode(tok, options={"verify_signature": False})` | Kunci algoritma eksplisit (`algorithms=["HS256"]`), kunci kuat dari env, verifikasi `exp`, dan set flag cookie `HttpOnly; Secure; SameSite` | Selalu verifikasi tanda tangan dan klaim JWT dengan algoritma tetap di server; lindungi cookie sesi dan rotasi ID sesi saat login/logout. | Uji token bertanda tangan tidak sah, token kedaluwarsa, dan algoritma tak diizinkan; pastikan semuanya ditolak (401). |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Kelemahan Manajemen JWT & Sesi (Improper JWT Verification / Broken Session Management).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Kesalahan konfigurasi—seperti tidak memverifikasi tanda tangan JWT, membiarkan header token menentukan algoritma secara bebas, memakai rahasia lemah (*weak secret*), atau tidak mencabut sesi saat logout—memungkinkan pemalsuan identitas pengguna, eskalasi hak akses menjadi admin, serta penggunaan ulang sesi yang sudah berakhir.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import jwt

   # Tidak aman: secret lemah di kode sumber dan verifikasi tanda tangan dimatikan
   SECRET = "rahasia123"

   def ambil_pengguna(token):
       return jwt.decode(token, SECRET, options={"verify_signature": False})
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import os, jwt

   JWT_SECRET = os.environ["JWT_SECRET"]  # Kunci acak panjang (>= 32 byte) dari environment

   # Konfigurasi cookie sesi aman jika memakai sesi berbasis cookie
   app.config.update(
       SESSION_COOKIE_HTTPONLY=True,
       SESSION_COOKIE_SECURE=True,
       SESSION_COOKIE_SAMESITE="Lax",
   )

   def ambil_pengguna(token):
       try:
           # Aman: algoritma dikunci secara eksplisit dan klaim wajib diverifikasi
           return jwt.decode(
               token,
               JWT_SECRET,
               algorithms=["HS256"],
               options={"require": ["sub", "exp", "iat"]},
           )
       except jwt.InvalidTokenError:
           return None
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Selalu tentukan daftar algoritma yang diizinkan secara eksplisit di sisi server (jangan pernah menerima algoritma dari header token tanpa *allowlist*, dan tolak algoritma tanpa tanda tangan).
   - Gunakan rahasia acak berkekuatan kriptografis tinggi (minimal 256-bit untuk HMAC) dan simpan di *environment variable* / *secret manager*, bukan di repositori kode.
   - Terapkan masa berlaku (`exp`) singkat pada token akses dan sediakan mekanisme pencabutan (*revocation list* / rotasi *refresh token*) saat logout atau ganti kata sandi.
   - Untuk sesi berbasis cookie, aktifkan `HttpOnly`, `Secure`, `SameSite`, dan regenerasi ID sesi setiap kali berhasil login untuk mencegah *session fixation*.
6. **Checklist verifikasi/regresi:**
   - [ ] Uji token yang diubah isi klaimnya atau bertanda tangan salah dan pastikan ditolak dengan HTTP 401.
   - [ ] Uji token yang sudah melewati waktu `exp` dan pastikan tidak lagi diterima.
   - [ ] Verifikasi rahasia penandatanganan tidak tersimpan *hardcoded* di kode sumber.
   - [ ] Pastikan setelah logout, sesi/token lama tidak dapat dipakai kembali untuk mengakses endpoint terproteksi.
7. **Referensi standar:**
   - **CWE-347:** Improper Verification of Cryptographic Signature
   - **CWE-384 / CWE-613:** Session Fixation / Insufficient Session Expiration
   - **OWASP Top 10 (2021):** A07:2021 – Identification and Authentication Failures
   - **OWASP Cheat Sheet:** Session Management & JSON Web Token Cheat Sheets

---

## 12. Misconfigurasi CORS (Cross-Origin Resource Sharing)

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **CORS Misconfiguration** | Memantulkan `Origin` apa saja + `Access-Control-Allow-Credentials: true` | Cocokkan `Origin` terhadap *allowlist* persis (`ALLOWED_ORIGINS`) + header `Vary: Origin` | Hanya izinkan *origin* tepercaya secara eksak; jangan pernah memantulkan header `Origin` secara membabi buta, terutama bersama kredensial. | Kirim permintaan dengan header `Origin` asing dan pastikan header `Access-Control-Allow-Origin` tidak dikembalikan. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Cross-Origin Resource Sharing (CORS) Misconfiguration.
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Kebijakan *Same-Origin Policy* (SOP) peramban melindungi data sensitif pengguna agar tidak dibaca oleh situs lain. Jika server memantulkan sembarang `Origin` dengan `Access-Control-Allow-Credentials: true`, maka situs pihak ketiga dapat membaca respons API privat milik pengguna yang sedang login.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   @app.after_request
   def tambah_cors(resp):
       origin = request.headers.get("Origin")
       if origin:
           # Tidak aman: mempercayai semua Origin sekaligus mengizinkan kredensial
           resp.headers["Access-Control-Allow-Origin"] = origin
           resp.headers["Access-Control-Allow-Credentials"] = "true"
       return resp
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   ALLOWED_ORIGINS = {"https://app.contoh-resmi.example"}

   @app.after_request
   def tambah_cors(resp):
       origin = request.headers.get("Origin")
       # Aman: pencocokan eksak terhadap allowlist origin tepercaya
       if origin in ALLOWED_ORIGINS:
           resp.headers["Access-Control-Allow-Origin"] = origin
           resp.headers["Access-Control-Allow-Credentials"] = "true"
           resp.headers["Vary"] = "Origin"
       return resp
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Gunakan pencocokan string persis (*exact match*) terhadap *allowlist* origin tepercaya (hindari pengecekan berbasis `startswith`, `endswith`, atau regex longgar yang bisa terkelabui subdomain serupa).
   - Jangan izinkan `Origin: null` pada endpoint sensitif.
   - Hanya aktifkan `Access-Control-Allow-Credentials: true` jika benar-benar dibutuhkan untuk origin tepercaya.
   - Sertakan header `Vary: Origin` agar *cache/proxy* tidak mencampur respons antar-origin.
   - Ingat bahwa CORS bukan pengganti autentikasi maupun proteksi CSRF.
6. **Checklist verifikasi/regresi:**
   - [ ] Kirim permintaan dengan header `Origin` dari domain tidak dikenal dan pastikan tidak ada header `Access-Control-Allow-Origin` pada respons.
   - [ ] Uji nilai `Origin: null` dan variasi subdomain mirip domain resmi; pastikan semuanya ditolak.
   - [ ] Verifikasi header `Vary: Origin` hadir ketika `Access-Control-Allow-Origin` bersifat dinamis berdasarkan *allowlist*.
7. **Referensi standar:**
   - **CWE-942:** Permissive Cross-domain Policy with Untrusted Domains
   - **OWASP Top 10 (2021):** A05:2021 – Security Misconfiguration
   - **OWASP Cheat Sheet:** HTML5 Security Cheat Sheet (CORS)

---

## 13. Race Condition (TOCTOU)

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Race Condition (TOCTOU)** | Baca `saldo`, cek `if saldo >= n`, lalu `UPDATE` terpisah | `UPDATE akun SET saldo = saldo - ? WHERE id = ? AND saldo >= ?` dalam transaksi atomik | Gabungkan pemeriksaan dan perubahan state dalam satu operasi atomik/terkunci di basis data serta tambahkan *constraint* integritas data. | Kirim beberapa permintaan paralel untuk transaksi bernilai batas saldo dan pastikan hanya satu yang berhasil serta saldo tidak pernah negatif. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Race Condition / Time-of-Check to Time-of-Use (TOCTOU).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Ketika dua atau lebih permintaan masuk secara bersamaan (*concurrent*), celah waktu antara pemeriksaan syarat (*check*) dan pembaruan data (*use*) membuat kedua permintaan sama-sama lolos pemeriksaan. Dampaknya dapat berupa penarikan saldo ganda, pemakaian voucher satu kali secara berulang, atau rusaknya integritas data bisnis.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   @app.post("/tarik")
   def tarik_saldo():
       uid = session["user_id"]
       jumlah = int(request.form["jumlah"])
       # Tidak aman: jarak waktu antara pengecekan (SELECT) dan pembaruan (UPDATE)
       saldo = db.execute("SELECT saldo FROM akun WHERE id = ?", (uid,)).fetchone()[0]
       if saldo < jumlah or jumlah <= 0:
           abort(400)
       db.execute("UPDATE akun SET saldo = saldo - ? WHERE id = ?", (jumlah, uid))
       db.commit()
       return "Berhasil"
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   @app.post("/tarik")
   def tarik_saldo():
       uid = session["user_id"]
       jumlah = int(request.form["jumlah"])
       if jumlah <= 0:
           abort(400)
       # Aman: pemeriksaan dan pengurangan dilakukan secara atomik dalam satu perintah
       with db:
           cur = db.execute(
               "UPDATE akun SET saldo = saldo - ? WHERE id = ? AND saldo >= ?",
               (jumlah, uid, jumlah),
           )
           if cur.rowcount != 1:
               abort(400)
       return "Berhasil"
   ```
   > [!IMPORTANT]
   > Lengkapi pula skema tabel dengan batasan `CHECK (saldo >= 0)` atau penguncian baris `SELECT ... FOR UPDATE` pada RDBMS seperti PostgreSQL/MySQL.
5. **Prinsip perbaikan dan praktik terbaik:**
   - Gunakan pembaruan bersyarat atomik (*atomic conditional update*) atau penguncian transaksi (`SELECT ... FOR UPDATE` / tingkat isolasi transaksi yang sesuai).
   - Terapkan aturan integritas langsung di level basis data (`UNIQUE` untuk kupon/transaksi sekali pakai, `CHECK (saldo >= 0)` untuk saldo).
   - Gunakan *idempotency key* untuk endpoint transaksi agar pengulangan permintaan yang sama tidak diproses dua kali.
6. **Checklist verifikasi/regresi:**
   - [ ] Jalankan uji konkurensi (*concurrency test*) dengan mengirim beberapa permintaan paralel sekaligus terhadap aksi berbatas kuota/saldo.
   - [ ] Pastikan jumlah transaksi berhasil sesuai kuota dan nilai saldo/stok tidak pernah bernilai negatif.
   - [ ] Verifikasi *database constraint* (`UNIQUE` / `CHECK`) aktif pada kolom kritis.
7. **Referensi standar:**
   - **CWE-362:** Concurrent Execution using Shared Resource with Improper Synchronization
   - **CWE-367:** Time-of-check Time-of-use (TOCTOU) Race Condition
   - **OWASP Top 10 (2021):** A04:2021 – Insecure Design

---

## 14. Template Injection (Server-Side Template Injection / SSTI)

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Server-Side Template Injection (SSTI)** | `render_template_string(f"Halo {nama}")` | `render_template("halo.html", nama=nama)` | Pisahkan kode templat dari data pengguna: jangan pernah menyisipkan input ke string templat; kirimkan selalu sebagai variabel konteks. | Uji masukan yang mengandung sintaks kurung kurawal templat dan pastikan tampil literal sebagai teks biasa, tidak dievaluasi mesin templat. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Server-Side Template Injection (SSTI).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Ketika masukan pengguna digabungkan langsung ke dalam *kode sumber templat* (sebelum dikompilasi mesin templat seperti Jinja2, Twig, atau Freemarker), mesin templat akan mengevaluasi ekspresi yang ada di dalam masukan tersebut di sisi server. Ini berisiko membocorkan konfigurasi rahasia aplikasi hingga menyebabkan eksekusi kode di server.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   from flask import render_template_string, request

   @app.get("/sapa")
   def sapa():
       nama = request.args.get("nama", "Tamu")
       # Tidak aman: masukan pengguna menjadi bagian dari sumber templat
       return render_template_string(f"<h1>Halo, {nama}!</h1>")
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   from flask import render_template_string, request

   @app.get("/sapa")
   def sapa():
       nama = request.args.get("nama", "Tamu")
       # Aman: struktur templat statis, data pengguna dikirim sebagai variabel konteks
       return render_template_string("<h1>Halo, {{ nama }}!</h1>", nama=nama)
   ```
   > [!TIP]
   > Praktik terbaik: gunakan berkas templat statis terpisah melalui `render_template("sapa.html", nama=nama)`.
5. **Prinsip perbaikan dan praktik terbaik:**
   - Jangan pernah membangun string templat secara dinamis dari masukan pengguna.
   - Selalu kirim data pengguna melalui parameter/konteks variabel ke templat statis yang sudah ditentukan pengembang.
   - Jika fitur produk memang mengharuskan pengguna menyunting templat (misalnya templat email), gunakan mesin templat *logic-less* (seperti Mustache) atau lingkungan *sandbox* yang terisolasi ketat tanpa akses ke objek internal aplikasi.
6. **Checklist verifikasi/regresi:**
   - [ ] Audit semua pemanggilan fungsi rendering string templat (`render_template_string`, `Template(...)`) dan pastikan tidak ada interpolasi variabel pengguna di dalamnya.
   - [ ] Uji masukan yang mengandung tanda kurung kurawal atau sintaks ekspresi templat, lalu pastikan output menampilkannya secara harfiah (bukan hasil evaluasi).
   - [ ] Pastikan konteks templat tidak secara tak sengaja mengekspos objek sensitif atau rahasia aplikasi.
7. **Referensi standar:**
   - **CWE-1336:** Improper Neutralization of Special Elements Used in a Template Engine
   - **OWASP Top 10 (2021):** A03:2021 – Injection
   - **OWASP Web Security Testing Guide (WSTG):** WSTG-INPV-18 (Testing for Server-Side Template Injection)
