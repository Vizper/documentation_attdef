# Cheatsheet curl

> **Penting:** Set variabel ini **sebelum** jalankan command apapun di terminal.
> ```bash
> API_BASE="https://x.x.x.x"      
> TOKEN="ISI_JWT_TOKEN_HASIL_LOGIN"
> CID=1   # challenge_id, ganti sesuai soal
> ```
> Flag `-k` **wajib** di semua command karena server pakai sertifikat HTTPS *self-signed*.

---

## 1. Akun & Tim (8 Endpoints)

### Login — Simpan token dari response secara manual!
```bash
curl -ksS -X POST "$API_BASE/api/v2/authenticate" \
  -H "Content-Type: application/json" \
  -d '{"email": "xxxx@xxxx.xxx", "password": "password123"}'
```
> Response: `{"token": "eyJ..."}` → copy nilai `token`, simpan ke `TOKEN`.

### Registrasi Akun Baru
```bash
curl -ksS -X POST "$API_BASE/api/v2/register" \
  -H "Content-Type: application/json" \
  -d '{"display_name": "Xxxxx", "email": "new@xxx.id", "password": "password123"}'
```

### Cek Sesi (Siapa Saya, Tim Apa)
```bash
curl -ksS -X GET "$API_BASE/api/v2/session" \
  -H "Authorization: Bearer $TOKEN"
```

### Gabung ke Tim
```bash
curl -ksS -X POST "$API_BASE/api/v2/me/team" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"team_key": "KEY-XXX"}'
```
> Hanya perlu kalau `team_id` di `/session` masih `0`. Response mengandung `token` baru — update `TOKEN`!

### Perbarui Profil (Kapten saja bisa ubah nama tim)
```bash
curl -ksS -X PUT "$API_BASE/api/v2/me/profile" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"display_name": "XXX_Captain", "email": "captain@xxx.id", "team_name": "xxx_Team", "team_contact_email": "xxx@xxx.id"}'
```
> Response mengandung `token` baru — update `TOKEN`!

### Ubah Password
```bash
curl -ksS -X PUT "$API_BASE/api/v2/me/password" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"current_password": "password123", "new_password": "password_baru"}'
```
> **PERINGATAN:** Mengubah password **membatalkan JWT lama**. Harus login ulang untuk dapat `TOKEN` baru.

### Lihat Anggota Tim
```bash
curl -ksS -X GET "$API_BASE/api/v2/me/team/members" \
  -H "Authorization: Bearer $TOKEN"
```

### Alihkan Peran Kapten ke Anggota Lain
```bash
curl -ksS -X POST "$API_BASE/api/v2/me/team/captain" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"player_id": 2}'
```
> Ganti `2` dengan `player_id` anggota yang diinginkan (cek dari endpoint Members di atas). Response mengandung `token` baru.

---

## 2. Challenge & Koneksi (5 Endpoints)

### Lihat Semua Challenge (Publik, Tanpa Token)
```bash
curl -ksS -X GET "$API_BASE/api/v2/challenges"
```
> Response berisi `id`, `name`, `category` (web/pwn/crypto), `protocol` (http/tcp), `has_source_download`, `maintenance`.

### Peta IP:Port Semua Tim (Penting untuk Attack!)
```bash
curl -ksS -X GET "$API_BASE/api/v2/services" \
  -H "Authorization: Bearer $TOKEN"
```
> Format response: `{ "1": { "101": ["10.80.1.1:8000"], "102": ["10.80.2.1:8000"], ... }, "2": {...} }`
> Kunci luar = `challenge_id`, kunci dalam = `team_id`.

### Unduh Source Code Challenge
```bash
curl -ksS -X GET "$API_BASE/api/v2/challenges/$CID/source" \
  -H "Authorization: Bearer $TOKEN" \
  -O -J
```
> `-O -J` → simpan file dengan nama aslinya (biasanya `chal_N_src.tar.gz`).
> Di Postman: klik panah di sebelah **Send** → pilih **Send and Download**.

### Unduh Konfigurasi WireGuard VPN
```bash
curl -ksS --fail -X GET "$API_BASE/api/v2/me/wireguard" \
  -H "Authorization: Bearer $TOKEN" \
  -o wireguard_file.conf
```
> File `.conf` berisi `PrivateKey` — **jangan dibagikan ke siapapun**!
> Aktifkan WireGuard: `sudo wg-quick up ./wireguard_file.conf`

### Cek Status Layanan Tim Sendiri (SLA & SSH Unlock)
```bash
curl -ksS -X GET "$API_BASE/api/v2/team/services" \
  -H "Authorization: Bearer $TOKEN"
```
> Field penting: `sla_status` (`ok`/`faulty`/`flag_not_found`/`down`), `unlocked` (`true`/`false`), `reset_cooldown`.

---

## 3. Flag & Pemulihan (4 Endpoints)

### Kirim Batch Flag Lawan (1–128 flag per request)
```bash
curl -ksS -X POST "$API_BASE/api/v2/submit" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"flags": ["PLAYIT{FLAG_LAWAN_1}", "PLAYIT{FLAG_LAWAN_2}"]}'
```
> Begitu 1 flag dari `challenge_id` tertentu diterima (`status: accepted`), akses SSH untuk challenge itu **otomatis terbuka**.

### Ambil Kredensial SSH (Setelah `unlocked: true`)
```bash
curl -ksS -X POST "$API_BASE/api/v2/services/$CID/ssh-session" \
  -H "Authorization: Bearer $TOKEN"
```
> Tanpa body. Response: `{"host": "...", "port": 22, "username": "root", "password": "..."}`.
> Langsung SSH: `ssh root@<host> -p <port>` lalu masukkan password.

### Restart Service (0 Penalti, Cooldown 30 detik)
```bash
curl -ksS -X POST "$API_BASE/api/v2/services/$CID/reset/restart" \
  -H "Authorization: Bearer $TOKEN"
```
> Tanpa body. Mempertahankan semua patch/file yang sudah diubah. **Pakai ini setelah patch, bukan factory reset!**

### Factory Reset — BAHAYA!
```bash
curl -ksS -X POST "$API_BASE/api/v2/services/$CID/reset/factory" \
  -H "Authorization: Bearer $TOKEN"
```
> **PENALTI -25 POIN DEFENSE!** Menghapus seluruh patch dan flag aktif, mengembalikan service ke kondisi rentan awal. Cooldown 90 detik. Gunakan hanya jika service benar-benar rusak dan tidak bisa dipulihkan.

---

## 4. Pertandingan & Skor (6 Endpoints)

### Status Pertandingan & Tick Aktif (Publik)
```bash
curl -ksS -X GET "$API_BASE/api/v2/game/status"
```
> Field penting: `match.accepting_submissions`, `current_tick.id`, `scheduler.interval_seconds`, `total_ticks`.
> **Jangan submit flag kalau `accepting_submissions: false`!**

### Scoreboard (Publik)
```bash
curl -ksS -X GET "$API_BASE/api/v2/scoreboard"
```

### Status Freeze Scoreboard (Publik)
```bash
curl -ksS -X GET "$API_BASE/api/v2/scoreboard/freeze"
```

### Riwayat Serangan — Radar Intelijen (Publik)
```bash
# 20 serangan terbaru
curl -ksS "$API_BASE/api/v2/attacks?limit=20&offset=0"

# Siapa yang menyerang tim kita
curl -ksS "$API_BASE/api/v2/attacks?limit=50&offset=0&victim=SSS_Team"

# Serangan kita ke lawan
curl -ksS "$API_BASE/api/v2/attacks?limit=50&offset=0&attacker=SSS_Team"

# Filter berdasarkan tick
curl -ksS "$API_BASE/api/v2/attacks?limit=100&tick_from=5&tick_to=10"
```
> Query params opsional: `limit` (1–200), `offset`, `attacker`, `victim`, `service`, `tick_from`, `tick_to`.

### Pengumuman Panitia (Publik)
```bash
curl -ksS -X GET "$API_BASE/api/v2/announcements"
```

### Tema Platform (Publik)
```bash
curl -ksS -X GET "$API_BASE/api/v2/platform/appearance"
```

---

## Base Python Solver (Versi Benar — `requests`, Paralel)

> Versi `subprocess + curl` dari teman kurang optimal. Ini versi yang lebih aman: pakai `requests` (bawaan Python), paralel per target, timeout ketat, deduplikasi flag.

```python
#!/usr/bin/env python3
import re, time, threading, requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ===================== KONFIGURASI =====================
API_BASE        = "https://x.x.x.x"           
TOKEN           = "MASUKKAN_JWT_TOKEN_DI_SINI"  # Dari POST /api/v2/authenticate
CHALL_ID        = 1                             # ID challenge yang diserang
TICK_INTERVAL   = 180                           # Detik per tick (cek dari /api/v2/game/status)
FLAG_REGEX      = re.compile(r"PLAYIT\{[A-Za-z0-9_\-]+\}")
EXPLOIT_TIMEOUT = 8                             # Timeout per request exploit (detik)

submitted = set()
lock      = threading.Lock()

# ===================== EXPLOIT ========================
def exploit(host: str, port: int) -> str | None:
    """Tulis exploit sesuai vuln challenge. Return string flag atau None."""
    try:
        # Ganti ini dengan exploit sebenarnya:
        r = requests.get(f"http://{host}:{port}/", timeout=EXPLOIT_TIMEOUT)
        m = FLAG_REGEX.search(r.text)
        return m.group(0) if m else None
    except Exception:
        return None

# ===================== SUBMIT =========================
def submit_flag(flag: str) -> None:
    with lock:
        if flag in submitted:
            return
        submitted.add(flag)
    try:
        r = requests.post(
            f"{API_BASE}/api/v2/submit",
            json={"flags": [flag]},
            headers={"Authorization": f"Bearer {TOKEN}"},
            timeout=10, verify=False,
        )
        for item in r.json().get("results", []):
            status = item.get("status", "?")
            print(f"[{'+'  if status == 'accepted' else '-'}] {status}: {flag} — {item.get('detail', '')}")
    except Exception as e:
        print(f"[!] Submit error: {e}")

# ===================== TARGET =========================
def get_targets() -> list[tuple[str, int]]:
    """Ambil semua IP:Port lawan untuk CHALL_ID dari /api/v2/services."""
    try:
        r = requests.get(
            f"{API_BASE}/api/v2/services",
            headers={"Authorization": f"Bearer {TOKEN}"},
            timeout=10, verify=False,
        )
        svc = r.json().get(str(CHALL_ID), {})
        return [(h, int(p)) for eps in svc.values() for ep in eps for h, p in [ep.rsplit(":", 1)]]
    except Exception as e:
        print(f"[!] get_targets error: {e}")
        return []

# ===================== MAIN LOOP ======================
def attack_round() -> None:
    targets = get_targets()
    if not targets:
        print("[!] Tidak ada target. Cek TOKEN dan WireGuard aktif.")
        return
    print(f"[*] {len(targets)} target ditemukan, serang paralel...")

    def worker(host, port):
        flag = exploit(host, port)
        if flag:
            print(f"[+] Flag: {flag} ← {host}:{port}")
            submit_flag(flag)
        else:
            print(f"[-] No flag: {host}:{port}")

    threads = [threading.Thread(target=worker, args=(h, p), daemon=True) for h, p in targets]
    for t in threads: t.start()
    for t in threads: t.join(timeout=EXPLOIT_TIMEOUT + 2)

def main() -> None:
    print("[*] Solver dimulai. Ctrl+C untuk berhenti.")
    while True:
        t0 = time.time()
        print(f"\n[*] {time.strftime('%Y-%m-%d %H:%M:%S')}")
        attack_round()
        wait = TICK_INTERVAL - (time.time() - t0)
        if wait > 0:
            print(f"[*] Menunggu {int(wait)}s untuk tick berikutnya...")
            time.sleep(wait)
        else:
            print("[!] Eksekusi melebihi interval tick!")

if __name__ == "__main__":
    main()
```
