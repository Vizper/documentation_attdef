# documentation_attdef

Toolkit, dokumentasi, dan panduan *Attack & Defense CTF* (PLAY IT! PLUS API v2.0.0) untuk automasi serangan, manajemen tim/service, *hardening*, dan *secure coding* saat patching.

---

## 1. Struktur & Fungsi File

### A. Konfigurasi & Klien API
| File | Fungsi |
| :--- | :--- |
| [config.json](config.json) | Menyimpan `api_base`, kredensial (`email`, `password`), `team_id`, JWT `token`, `flag_regex`, serta konfigurasi worker & delay per tick. |
| [playit_client.py](playit_client.py) | Wrapper API (`PlayItClient`) dengan dukungan TLS self-signed, bypass proxy sistem (untuk jaringan WireGuard), retry otomatis saat `HTTP 429 Retry-After`, autentikasi JWT, download WireGuard/source, submit flag batch, dan kontrol service. |
| [playit_cli.py](playit_cli.py) | CLI operasional manual: `register`, `bootstrap`, `status`, `ssh`, `restart`, `factory-reset`, dan `submit`. |

### B. Mesin Eksekusi & Solver
| File | Fungsi |
| :--- | :--- |
| [attack_engine.py](attack_engine.py) | Mesin paralel yang memuat modul di `exploits/` (`chal_<id>_<nama>.py`), memantau pergantian tick, menjalankan Wave 1 & Wave 2 ke semua target lawan (kecuali `team_id` sendiri), melakukan deduplikasi & batch submit flag (maks 128 per batch), dan menampilkan info SSH saat challenge ter-unlock. |
| [attack_engine_curl.py](attack_engine_curl.py) | Versi multi-thread dengan dukungan native `curl` (file `chal_<id>_<nama>.sh` di `exploits/`, modul `.py`, maupun mode ad-hoc `--challenge` + `--curl` dengan placeholder `{host}` dan `{port}`). |
| [exploits/chal_1_example.py](exploits/chal_1_example.py) | Contoh template modul solver yang kompatibel dengan `attack_engine.py`. |

### C. Panduan Defense, Hardening & Referensi
| File | Fungsi |
| :--- | :--- |
| [server_hardening.md](server_hardening.md) | Checklist cepat pengamanan server/service setelah akses SSH terbuka. |
| [curl_cheatsheet.md](curl_cheatsheet.md) | Kumpulan perintah `curl` manual untuk berinteraksi dengan API kompetisi. |
| [panduan_secure_coding_web.md](panduan_secure_coding_web.md) | Panduan perbaikan kerentanan & *secure coding* kategori Web. |
| [panduan_secure_coding_pwn.md](panduan_secure_coding_pwn.md) | Panduan perbaikan kerentanan & *secure coding* kategori Pwn / Binary. |
| [panduan_secure_coding_crypto.md](panduan_secure_coding_crypto.md) | Panduan perbaikan kerentanan & *secure coding* kategori Cryptography. |
| [panduan_secure_coding_re.md](panduan_secure_coding_re.md) | Panduan perbaikan kerentanan & *secure coding* kategori Reverse Engineering. |
| [panduan_secure_coding_forensics.md](panduan_secure_coding_forensics.md) | Panduan perbaikan kerentanan & *secure coding* kategori Forensics / Log Analysis. |

---

## 2. Alur Pemakaian Saat Hari-H

### Langkah 1 — Setup Akun, VPN & Source (Sekali di Awal)
1. **Register** (lewati jika akun sudah dibuatkan panitia):
   ```bash
   python3 playit_cli.py register \
     --api https://<SERVER>:<PORT> \
     --display-name '<NAMA>' \
     --email <EMAIL> \
     --password '<PASSWORD>' \
     --insecure
   ```
2. **Bootstrap** (login, join tim jika `team_id == 0`, download WireGuard, download & ekstrak source challenge ke `downloads/sources/`, dan simpan target ke `downloads/targets.json`):
   ```bash
   python3 playit_cli.py bootstrap \
     --api https://<SERVER>:<PORT> \
     --email <EMAIL> \
     --password '<PASSWORD>' \
     --team-key '<TEAM_KEY>' \
     --insecure
   ```
3. **Aktifkan WireGuard** menggunakan konfigurasi `.conf` di `downloads/wireguard/`.
4. **Verifikasi `flag_regex`** di [config.json](config.json) agar sesuai dengan format flag lomba.

### Langkah 2 — Jalankan Attack Engine
1. Taruh script solver per challenge di folder `exploits/` dengan format nama `chal_<id>_<nama>.py` (atau `chal_<id>_<nama>.sh` jika menggunakan `attack_engine_curl.py`).
2. Uji 1 gelombang terlebih dahulu:
   ```bash
   python3 attack_engine.py --once
   ```
3. Jalankan mode daemon agar otomatis mengeksekusi Wave 1 & Wave 2 setiap pergantian tick:
   ```bash
   python3 attack_engine.py
   ```
4. **Alternatif pakai `curl` multi-thread ([attack_engine_curl.py](attack_engine_curl.py))**:
   - **Via script `.sh` di `exploits/`** (`$1` = host, `$2` = port):
     ```bash
     # contoh isi exploits/chal_1_web.sh
     #!/usr/bin/env bash
     curl -s --noproxy '*' --max-time 3 "http://$1:$2/<ENDPOINT>"
     ```
     ```bash
     python3 attack_engine_curl.py --once   # tes 1 gelombang
     python3 attack_engine_curl.py          # daemon otomatis tiap tick
     ```
   - **Via one-liner ad-hoc** (`{host}` dan `{port}` otomatis diisi oleh engine untuk semua target lawan):
     ```bash
     python3 attack_engine_curl.py \
       --challenge 1 \
       --curl "curl -s --noproxy '*' --max-time 3 'http://{host}:{port}/<ENDPOINT>'" \
       --once
     ```
     *(Hilangkan `--once` jika ingin one-liner tersebut jalan terus sebagai daemon tiap tick.)*

### Langkah 3 — Defense & Patching (Begitu SSH Ter-unlock)
1. Saat flag pertama dari suatu challenge diterima, `attack_engine.py` akan mencetak kredensial SSH. Bisa juga dicek manual dengan:
   ```bash
   python3 playit_cli.py ssh -c <CHALLENGE_ID>
   ```
2. Masuk ke server challenge via SSH, terapkan checklist di [server_hardening.md](server_hardening.md), lalu patch source code mengacu pada `panduan_secure_coding_*.md` sesuai kategorinya.
3. Restart service agar patch aktif (0 penalti, cooldown 30 detik):
   ```bash
   python3 playit_cli.py restart -c <CHALLENGE_ID>
   ```
   > **Catatan:** Hindari `factory-reset` kecuali service benar-benar rusak total, karena menghapus semua patch dan terkena penalti `-25` Defense.

### Langkah 4 — Monitoring & Submit Manual
- Cek status tick, SLA service tim kita, status unlock SSH, dan scoreboard:
  ```bash
  python3 playit_cli.py status
  ```
- Submit flag manual jika diperlukan:
  ```bash
  python3 playit_cli.py submit <FLAG_1> <FLAG_2>
  ```
