# Panduan Server Hardening untuk Attack & Defense CTF

Hardening di Attack & Defense (A&D) beda dengan hardening server biasa karena ada **Checker / SLA Bot** dari panitia. Salah langkah sedikit, service dianggap down dan poin SLA langsung turun.

---

## 0. Aturan Emas A&D (Wajib Tahu Sebelum Sentuh Apapun)

1. **Backup dulu sebelum edit apapun**
   ```bash
   cp -a /var/www/html /root/backup_www
   # atau di container challenge:
   cp -a /app /root/backup_app
   ```
2. **Jangan blokir IP lawan atau port service di firewall**
   Di hampir semua lomba A&D (termasuk LKSN & PLAY IT! PLUS), memblokir IP lawan via `iptables`/`ufw` **dilarang** dan bikin **SLA gagal** (checker juga sering datang dari subnet yang sama atau dicek secara acak).
3. **Jangan ubah permission/lokasi `flag.txt` sembarangan**
   Checker/bot panitia menulis flag baru ke `flag.txt` (atau ke database) setiap tick. Kalau `flag.txt` kamu kunci jadi read-only (`chattr +i` atau `chmod 000`), bot gagal update flag → SLA error.
4. **Cek apakah kamu di VM penuh (LKSN) atau Container per-service (PLAY IT! PLUS)**
   - **VM penuh (LKSN):** Kamu pegang full Linux OS (`ufw`, `sudo`, `cron`, `php.ini`, `mysql`, dll). Semua langkah di bawah berlaku.
   - **Container per-service:** Biasanya cuma ada 1 proses web/binary + `root`/`app`. Fokus ke **permission file**, **disable debug/shell**, dan **patch kode**.

---

## 1. Hak Akses & Isolasi User (File Permissions)

Tujuan: Kalaupun lawan berhasil RCE (Remote Code Execution) atau upload webshell lewat celah aplikasi, mereka **tidak bisa mengubah source code** atau menanam backdoor permanen.

### Prinsip Least Privilege
- Service web/app **TIDAK BOLEH** jalan sebagai `root`. Harus jalan sebagai user biasa (misal `www-data`, `nobody`, atau user khusus `ctfapp`).
- Pemilik file aplikasi adalah `root`, sedangkan user service hanya boleh **baca (read)** dan **eksekusi (execute)**, **tidak boleh tulis (write)**.

```bash
# Cek user yang menjalankan service
ps aux | grep -E "python|php|apache|nginx|node"

# Set kepemilikan file ke root, dan izin read-only untuk user lain (www-data)
chown -R root:root /var/www/html
chmod -R 755 /var/www/html          # folder bisa diakses, file tidak bisa diedit www-data
find /var/www/html -type f -exec chmod 644 {} \;
```

### Khusus Folder Upload (Jika Service Punya Fitur Upload)
Folder upload harus bisa ditulis oleh `www-data`, tapi **tidak boleh mengeksekusi script** (misal file `.php` di folder upload tidak boleh dijalankan sebagai PHP).

- **Di Nginx** (tambahkan di config site):
  ```nginx
  location /uploads/ {
      location ~ \.php$ {
          deny all;
      }
  }
  ```
- **Di Apache** (buat file `/var/www/html/uploads/.htaccess`):
  ```apache
  php_flag engine off
  Options -ExecCGI
  ```

---

## 2. Mencegah Privilege Escalation (PrivEsc)

Tujuan: Kalau lawan dapat shell sebagai user rendah (`www-data`), mereka **mentok** dan tidak bisa naik jadi `root`.

### A. Audit & Hapus SUID/SGID Berbahaya
Binary dengan bit SUID (`-rws...`) berjalan dengan hak akses pemiliknya (sering kali `root`), siapapun yang menjalankannya.

```bash
# Cari semua file SUID milik root
find / -perm -4000 -user root -type f 2>/dev/null
```

**Waspada jika menemukan binary ini punya SUID:**
`python`, `python3`, `bash`, `sh`, `find`, `vim`, `nano`, `cp`, `mv`, `tar`, `awk`, `perl`, `php`, `curl`, `wget`, `nc`.
Jika ada yang tidak wajar, cabut bit SUID-nya:
```bash
chmod u-s /usr/bin/python3   # contoh jika python3 punya SUID
```

### B. Audit `sudo` (`/etc/sudoers`)
Pastikan `www-data` atau user service tidak punya izin `sudo`.
```bash
# Cek hak sudo seluruh user
cat /etc/sudoers
ls -la /etc/sudoers.d/
```
Hapus baris mencurigakan seperti:
`www-data ALL=(ALL) NOPASSWD: ALL` atau `NOPASSWD: /usr/bin/find`.

### C. Audit Cron Jobs
Lawan atau pembuat soal sering menaruh script yang dijalankan `root` tiap menit, tapi file script-nya bisa diedit oleh user biasa (`chmod 777`).

```bash
# Cek semua cron job sistem
cat /etc/crontab
ls -la /etc/cron.d/ /etc/cron.daily/ /etc/cron.hourly/
crontab -l
```
Jika ada script cron milik `root`, pastikan permission script-nya `700` dan pemiliknya `root:root`:
```bash
chown root:root /path/to/cron_script.sh
chmod 700 /path/to/cron_script.sh
```

### D. Cek File Kritis & User Backdoor
```bash
# 1. Cek apakah ada user lain dengan UID 0 (setara root) selain 'root'
awk -F: '($3 == 0) {print}' /etc/passwd

# 2. Pastikan /etc/passwd dan /etc/shadow tidak bisa ditulis user biasa
ls -l /etc/passwd /etc/shadow
# Harusnya:
# -rw-r--r-- root root /etc/passwd
# -rw-r----- root shadow /etc/shadow

# 3. Cek apakah ada SSH key asing (backdoor akses)
cat /root/.ssh/authorized_keys 2>/dev/null
cat /home/*/.ssh/authorized_keys 2>/dev/null

# 4. Ganti password default user & root jika pakai password standar dari panitia
passwd
```

---

## 3. Firewall & Network Hardening (Versi Aman A&D)

### A. Tutup Port Internal yang Bocor ke Publik
Sering kali MySQL (`3306`), PostgreSQL (`5432`), atau Redis (`6379`) ter-bind ke `0.0.0.0` (bisa diakses dari jaringan lawan), padahal hanya dipakai oleh aplikasi web di mesin yang sama.

```bash
# Cek semua port yang sedang listening dan IP bind-nya
ss -tulpn
```
Jika ada database atau service internal yang listen di `0.0.0.0` atau `:::`:
1. Ubah config-nya agar hanya listen di `127.0.0.1` (`bind-address = 127.0.0.1`).
2. Atau blokir akses dari luar untuk port tersebut via `ufw`/`iptables`:
   ```bash
   # Contoh: izinkan port service (80, 8000) & SSH (22), blokir port DB dari luar
   ufw default allow outgoing
   ufw default deny incoming
   ufw allow 22/tcp      # SSH
   ufw allow 80/tcp      # Web service (sesuaikan dengan port soal!)
   ufw allow 8000/tcp    # Tambah semua port challenge yang dicek panitia!
   ufw enable
   ```
> [!WARNING]
> **Selalu cek semua port challenge dulu** pakai `ss -tulpn` sebelum menjalankan `ufw default deny incoming`. Jika ada 1 port challenge yang lupa di-`allow`, SLA langsung merah!

### B. Egress Filtering (Blokir Reverse Shell!)
Jika aplikasi web kamu **tidak perlu** melakukan request keluar (hanya menerima request masuk dan membalasnya), kamu bisa memblokir koneksi **keluar (OUTBOUND)** dari user `www-data`. Ini langsung mematikan semua *reverse shell* (`bash -i`, `nc`, `python socket`, `curl` ke server lawan).

```bash
# Dengan iptables: blokir semua koneksi keluar baru yang dibuat oleh user www-data
# (koneksi balasan dari request masuk yang sudah ESTABLISHED tetap jalan!)
iptables -A OUTPUT -m owner --uid-owner www-data -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -m owner --uid-owner www-data -o lo -j ACCEPT
iptables -A OUTPUT -m owner --uid-owner www-data -j DROP
```
**Efeknya:**
- Web tetap bisa melayani request HTTP masuk dari user & checker panitia (`ESTABLISHED,RELATED`).
- Web tetap bisa connect ke MySQL lokal di `127.0.0.1` (`-o lo`).
- Jika attacker dapat RCE dan coba kirim flag keluar pakai `curl http://ip-lawan/...` atau buka reverse shell ke IP lawan → **gagal total!**

---

## 4. Hardening Service (Web, Python, PHP, Database)

### A. Python / Flask / Node.js
- **Matikan Debug Mode:** Di Flask (`app.run(debug=True)`), attacker bisa buka `/console` atau memicu error untuk dapat **Werkzeug Interactive Debugger** = RCE langsung! Pastikan selalu `debug=False`.
- **Jangan jalankan sebagai `root`:** Jalankan pakai user khusus atau `nobody`.

### B. PHP (`php.ini`)
Lokasi biasanya di `/etc/php/*/apache2/php.ini` atau `/etc/php/*/fpm/php.ini`.
Matikan fungsi eksekusi shell dan file remote include:
```ini
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source
allow_url_fopen = Off
allow_url_include = Off
expose_php = Off
display_errors = Off
```
Lalu restart Apache/PHP-FPM (`systemctl restart apache2` atau `systemctl restart php8.x-fpm`).

### C. Database (MySQL / MariaDB / PostgreSQL)
- **Ganti password root/app DB** jika masih default (misal `root:root` atau `admin:admin`) — jangan lupa update juga config password di kode webnya agar web tidak error!
- **Matikan baca/tulis file lewat SQL:** Di MySQL `/etc/mysql/my.cnf`:
  ```ini
  [mysqld]
  bind-address = 127.0.0.1
  local-infile = 0
  secure-file-priv = /dev/null
  ```
  Ini mencegah attacker memakai `LOAD_FILE('/flag.txt')` atau `INTO OUTFILE '/var/www/html/shell.php'` lewat celah SQL Injection.

---

## 5. Checklist Cepat 5 Menit Pertama Saat Masuk Server

Jalankan urutan ini begitu akses SSH terbuka:

```bash
# 1. Backup semua kode challenge
cp -a /var/www /root/backup_www 2>/dev/null; cp -a /app /root/backup_app 2>/dev/null

# 2. Cek port yang terbuka & proses yang jalan
ss -tulpn
ps auxf

# 3. Cek user UID 0 & SSH authorized_keys (cari backdoor bawaan)
awk -F: '($3 == 0) {print}' /etc/passwd
cat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null

# 4. Cek SUID & sudoers (cari celah PrivEsc bawaan)
find / -perm -4000 -user root -type f 2>/dev/null
cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -v "^#" | grep -v "^$"

# 5. Cek cron jobs
cat /etc/crontab
ls -la /etc/cron.d/

# 6. Cek file yang baru saja diubah/ditaruh di folder web
find /var/www -type f -mmin -60 2>/dev/null
```

Setelah kondisi OS bersih dan terkunci, baru fokus **membaca source code** dan **menambal celah aplikasinya** (SQLi, LFI, SSTI, dll) lalu langsung cek SLA!
