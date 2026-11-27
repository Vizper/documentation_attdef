# Panduan Secure Coding: Cryptography (CTF Attack & Defense)

> [!NOTE]
> Dokumen ini disusun khusus untuk pelatihan **CTF Attack & Defense** dengan fokus pada **pencegahan kesalahan implementasi kriptografi, penggunaan pustaka standar, dan verifikasi regresi** bagi pengembang junior. Seluruh contoh bersifat edukatif, minimal, dan tidak menyertakan alat pemecah kunci maupun *payload* serangan siap pakai.

## Daftar Isi

1. [Weak Randomness](#1-weak-randomness)
2. [ECB Mode](#2-ecb-mode)
3. [Nonce Reuse](#3-nonce-reuse)
4. [Padding Oracle](#4-padding-oracle)
5. [Weak Hash](#5-weak-hash)
6. [Hardcoded Key](#6-hardcoded-key)
7. [Timing Leak](#7-timing-leak)
8. [Insecure Key Exchange](#8-insecure-key-exchange)
9. [Ringkasan Pemilihan Primitif Kriptografi Modern](#ringkasan-pemilihan-primitif-kriptografi-modern)

---

## 1. Weak Randomness

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Weak Randomness** | `random.seed(int(time.time())); random.randbytes(16)` | `secrets.token_bytes(16)` atau `secrets.token_urlsafe(32)` | Gunakan CSPRNG (*Cryptographically Secure PRNG*) bawaan OS untuk seluruh kunci, token sesi, OTP, *salt*, dan *nonce*. | Audit kode agar modul `random` tidak pernah digunakan pada fungsi keamanan/autentikasi/kriptografi. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Weak Randomness (Penggunaan PRNG Non-Kriptografis / Seed Dapat Diprediksi).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Generator angka acak umum (seperti `random` di Python atau `rand()` di C) bersifat deterministik dan dirancang untuk simulasi, bukan keamanan. Jika digunakan untuk membuat token sesi, kode reset kata sandi, atau kunci enkripsi—terlebih lagi jika di-*seed* dengan waktu (`time.time()`)—keluarannya dapat diprediksi sehingga sesi atau kunci bisa direkonstruksi pihak luar.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import random, string, time

   def buat_token_reset():
       # Tidak aman: PRNG non-kriptografis dengan seed waktu yang dapat ditebak
       random.seed(int(time.time()))
       return "".join(random.choices(string.ascii_letters + string.digits, k=32))
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import secrets

   def buat_token_reset():
       # Aman: menggunakan CSPRNG bawaan sistem operasi (256-bit entropi)
       return secrets.token_urlsafe(32)
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Selalu gunakan **CSPRNG** standar bahasa/OS: `secrets` atau `os.urandom` (Python), `crypto.randomBytes` (Node.js), `crypto/rand` (Go), `getrandom()` / `/dev/urandom` (Linux/C).
   - Jangan pernah memanggil `seed()` secara manual menggunakan timestamp, PID, atau ID pengguna pada generator acak untuk tujuan keamanan.
   - Pastikan panjang entropi memadai (minimal 128-bit untuk token/nonce, 256-bit untuk kunci rahasia).
6. **Checklist verifikasi/regresi:**
   - [ ] Pindai basis kode untuk memastikan `import random`, `Math.random()`, dan `srand()/rand()` tidak dipakai di alur autentikasi, token, OTP, *salt*, atau kunci.
   - [ ] Pastikan tidak ada penetapan *seed* manual pada generator acak kriptografis.
   - [ ] Verifikasi panjang token yang dihasilkan minimal 16 byte (128-bit) atau 32 byte (256-bit) sebelum *encoding*.
7. **Referensi standar:**
   - **CWE-338:** Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)
   - **CWE-330:** Use of Insufficiently Random Values
   - **OWASP Top 10 (2021):** A02:2021 – Cryptographic Failures
   - **OWASP Cryptographic Storage Cheat Sheet**

---

## 2. ECB Mode

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **ECB Mode** | `Cipher(algorithms.AES(key), modes.ECB())` | `AESGCM(key).encrypt(nonce, data, aad)` | Hindari mode deterministik tanpa *IV/nonce* (ECB); gunakan enkripsi terautentikasi (**AEAD**) seperti AES-GCM atau ChaCha20-Poly1305. | Pastikan enkripsi *plaintext* identik dua kali menghasilkan *ciphertext* berbeda dan tidak ada penggunaan `modes.ECB()` di kode. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Penggunaan Mode Enkripsi AES-ECB (*Electronic Codebook*).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Mode ECB mengenkripsi setiap blok 16 byte secara independen tanpa *nonce/IV*. Akibatnya, blok *plaintext* yang sama selalu menghasilkan blok *ciphertext* yang sama persis. Dari sisi pertahanan, ini membocorkan pola data berulang dan memungkinkan blok *ciphertext* disusun ulang atau ditukar tanpa terdeteksi karena tidak memiliki perlindungan integritas (*authentication tag*).
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

   def enkripsi_data(key: bytes, blok_16b: bytes) -> bytes:
       # Tidak aman: mode ECB deterministik dan tidak melindungi integritas data
       enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
       return enc.update(blok_16b) + enc.finalize()
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import os
   from cryptography.hazmat.primitives.ciphers.aead import AESGCM

   def enkripsi_data(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
       # Aman: AES-GCM (AEAD) menjamin kerahasiaan sekaligus integritas (tag autentikasi)
       nonce = os.urandom(12)
       ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
       return nonce + ciphertext

   def dekripsi_data(key: bytes, paket: bytes, aad: bytes = b"") -> bytes:
       nonce, ciphertext = paket[:12], paket[12:]
       return AESGCM(key).decrypt(nonce, ciphertext, aad)
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Jangan pernah menggunakan mode **ECB** pada data apa pun yang membutuhkan kerahasiaan.
   - Selalu gunakan mode **AEAD** (*Authenticated Encryption with Associated Data*) seperti **AES-256-GCM** atau **ChaCha20-Poly1305**.
   - Manfaatkan parameter `aad` (*Associated Data*) untuk mengikat konteks (misalnya `user_id` atau tujuan paket) agar *ciphertext* tidak dapat dipindahkan ke konteks lain.
6. **Checklist verifikasi/regresi:**
   - [ ] Pindai basis kode untuk memastikan tidak ada referensi ke `ECB` (`modes.ECB`, `AES.MODE_ECB`, `aes-*-ecb`).
   - [ ] Uji enkripsi terhadap *plaintext* yang sama dua kali berturut-turut dan pastikan *ciphertext* keluarannya berbeda setiap kali.
   - [ ] Uji pengubahan 1 byte pada *ciphertext* dan pastikan proses dekripsi menolaknya (`InvalidTag`).
7. **Referensi standar:**
   - **CWE-327:** Use of a Broken or Risky Cryptographic Algorithm
   - **CWE-353:** Missing Support for Integrity Check
   - **OWASP Top 10 (2021):** A02:2021 – Cryptographic Failures

---

## 3. Nonce Reuse

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Nonce Reuse** | `NONCE = b"\x00" * 12; aesgcm.encrypt(NONCE, msg, None)` | Bangkitkan `nonce = os.urandom(12)` baru pada setiap panggilan enkripsi dan simpan bersama *ciphertext* | Jangan pernah menggunakan pasangan `(key, nonce)` yang sama lebih dari satu kali pada mode stream/CTR/GCM/ChaCha20; rotasi kunci secara berkala. | Periksa seluruh fungsi enkripsi untuk memastikan *nonce* tidak statis/global dan selalu unik per pesan. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Nonce Reuse (Penggunaan Ulang *Nonce / Initialization Vector*).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Pada algoritma berbasis *keystream* seperti AES-GCM, AES-CTR, dan ChaCha20-Poly1305, menggunakan ulang pasangan `(key, nonce)` yang sama untuk dua pesan berbeda langsung menghancurkan kerahasiaan kedua pesan (hubungan antar-*plaintext* terbuka) dan pada AES-GCM juga meruntuhkan keamanan *authentication tag* sehingga pemalsuan pesan menjadi mungkin.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   from cryptography.hazmat.primitives.ciphers.aead import AESGCM

   # Tidak aman: nonce tetap dipakai berulang untuk semua pesan dengan kunci yang sama
   FIXED_NONCE = b"\x00" * 12

   def enkripsi_pesan(key: bytes, pesan: bytes) -> bytes:
       return AESGCM(key).encrypt(FIXED_NONCE, pesan, None)
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import os
   from cryptography.hazmat.primitives.ciphers.aead import AESGCM

   def enkripsi_pesan(key: bytes, pesan: bytes) -> bytes:
       # Aman: nonce 96-bit acak baru dibuat di setiap operasi enkripsi
       nonce = os.urandom(12)
       return nonce + AESGCM(key).encrypt(nonce, pesan, None)
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Buat *nonce* unik setiap kali memanggil fungsi enkripsi; jangan pernah menyimpannya sebagai konstanta, variabel global, atau nilai nol.
   - Simpan *nonce* di depan *ciphertext* (nonce tidak perlu dirahasiakan, tetapi **wajib unik**).
   - Untuk AES-GCM dengan *nonce* acak 96-bit, lakukan **rotasi kunci** jauh sebelum mencapai batas $2^{32}$ enkripsi per kunci; untuk volume sangat tinggi atau sistem terdistribusi, gunakan **XChaCha20-Poly1305** (nonce 192-bit) atau **AES-GCM-SIV** (*nonce-misuse resistant*).
6. **Checklist verifikasi/regresi:**
   - [ ] Audit seluruh pemanggilan `encrypt()` untuk memastikan *nonce* selalu dibangkitkan baru per operasi (tidak berasal dari konstanta atau sesi lama).
   - [ ] Buat uji unit yang memanggil fungsi enkripsi 100 kali dan memastikan seluruh *nonce* yang dihasilkan unik dan panjangnya tepat (12 byte untuk AES-GCM).
   - [ ] Pastikan mekanisme rotasi kunci (*key versioning / kid*) tersedia untuk layanan jangka panjang.
7. **Referensi standar:**
   - **CWE-323:** Reusing a Nonce, Key Pair in Encryption
   - **CWE-329:** Generation of Predictable IV with CBC Mode
   - **NIST SP 800-38D:** Recommendation for Block Cipher Modes of Operation: GCM

---

## 4. Padding Oracle

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Padding Oracle** | Dekripsi AES-CBC tanpa MAC dengan pesan galat berbeda untuk *padding* vs format data | Ganti ke **AEAD** (`AESGCM`) dan kembalikan satu pesan galat seragam untuk seluruh kegagalan dekripsi | Selalu verifikasi integritas *ciphertext* sebelum dekripsi (AEAD atau *Encrypt-then-MAC*) dan jangan bedakan respons kesalahan kriptografi. | Uji dekripsi dengan *ciphertext* rusak dan pastikan respons HTTP (kode status & isi pesan) identik untuk semua jenis kegagalan. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Padding Oracle Vulnerability.
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Ketika aplikasi mendekripsi *ciphertext* mode CBC tanpa autentikasi integritas terlebih dahulu, lalu mengembalikan pesan galat, kode status HTTP, atau waktu respons yang berbeda antara "padding tidak valid" dan "data aplikasi tidak valid", server secara tidak sadar bertindak sebagai *oracle*. Dari sudut pandang pertahanan, kebocoran sinyal biner sekecil itu memungkinkan pihak luar memulihkan isi *plaintext* maupun memalsukan token terenkripsi tanpa mengetahui kuncinya.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   from cryptography.hazmat.primitives import padding
   from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

   def baca_token_cbc(key: bytes, iv: bytes, ct: bytes):
       # Tidak aman: CBC tanpa verifikasi MAC + membocorkan status validitas padding
       dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
       padded = dec.update(ct) + dec.finalize()
       try:
           unpadder = padding.PKCS7(128).unpadder()
           data = unpadder.update(padded) + unpadder.finalize()
       except ValueError:
           return ("Error: padding tidak valid", 400)  # Membocorkan oracle!
       return (data.decode("utf-8"), 200)
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   from cryptography.exceptions import InvalidTag
   from cryptography.hazmat.primitives.ciphers.aead import AESGCM

   def baca_token_aead(key: bytes, paket: bytes):
       if len(paket) < 12 + 16:  # Minimal 12 byte nonce + 16 byte tag GCM
           return ("Token tidak valid", 400)
       nonce, ct = paket[:12], paket[12:]
       try:
           # Aman: AEAD memverifikasi integritas tag terlebih dahulu dan tidak memakai padding CBC
           data = AESGCM(key).decrypt(nonce, ct, None)
           return (data.decode("utf-8"), 200)
       except (InvalidTag, UnicodeDecodeError):
           # Aman: satu pesan galat dan kode status seragam untuk semua kegagalan
           return ("Token tidak valid", 400)
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - **Solusi utama:** Tinggalkan AES-CBC polos dan beralih ke mode **AEAD** (**AES-GCM** atau **ChaCha20-Poly1305**) yang tidak membutuhkan *padding* dan otomatis memverifikasi integritas.
   - Jika sistem lama wajib memakai CBC demi kompatibilitas, terapkan pola **Encrypt-then-MAC**: hitung HMAC-SHA256 atas `iv + ciphertext`, lalu verifikasi HMAC dengan `hmac.compare_digest` **sebelum** menjalankan dekripsi CBC.
   - Pastikan semua kegagalan autentikasi/dekripsi mengembalikan kode status dan pesan galat yang seragam (detail kesalahan cukup dicatat di log internal server).
6. **Checklist verifikasi/regresi:**
   - [ ] Audit seluruh kode dekripsi agar menggunakan AEAD atau *Encrypt-then-MAC* (bukan *MAC-then-Encrypt* atau CBC polos).
   - [ ] Uji pengiriman *ciphertext* yang dimodifikasi pada berbagai posisi byte dan pastikan respons (status HTTP & teks galat) selalu identik.
   - [ ] Pastikan *stack trace* pengecualian kriptografi tidak pernah dikirim ke klien.
7. **Referensi standar:**
   - **CWE-209:** Generation of Error Message Containing Sensitive Information
   - **CWE-649:** Reliance on Obfuscation or Encryption of Security-Relevant Inputs without Integrity Checking
   - **OWASP Top 10 (2021):** A02:2021 – Cryptographic Failures

---

## 5. Weak Hash

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Weak Hash** | `hashlib.md5(password.encode()).hexdigest()` | Gunakan KDF lambat + *salt* acak (`hashlib.scrypt` / **Argon2id**) untuk kata sandi; gunakan `SHA-256` hanya untuk integritas data | Jangan gunakan MD5/SHA-1; pisahkan kebutuhan *password hashing* (wajib KDF + *salt* unik) dari *hashing* integritas berkas (`SHA-256`/`SHA-3`). | Pindai kode agar bebas MD5/SHA-1; verifikasi dua pengguna dengan kata sandi sama menghasilkan hash berbeda karena *salt* unik. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Weak Hash (Penggunaan MD5/SHA-1 & Hashing Kata Sandi Tanpa Salt/KDF).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** MD5 dan SHA-1 sudah rentan terhadap kolisi (*collision*), sehingga tidak aman untuk verifikasi integritas maupun tanda tangan digital. Selain itu, fungsi hash cepat (termasuk SHA-256 polos tanpa *salt* dan iterasi) sangat tidak cocok untuk menyimpan kata sandi karena dapat dihitung sangat cepat pada perangkat keras modern apabila basis data bocor.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import hashlib

   def simpan_hash_sandi(password: str) -> str:
       # Tidak aman: MD5 lemah, cepat dihitung, dan tidak memakai salt unik
       return hashlib.md5(password.encode("utf-8")).hexdigest()
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import hashlib, hmac, secrets

   def buat_hash_sandi(password: str) -> tuple[bytes, bytes]:
       # Aman: KDF memory-hard bawaan Python (scrypt) dengan salt acak 16 byte unik
       salt = secrets.token_bytes(16)
       dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
       return salt, dk

   def verifikasi_sandi(password: str, salt: bytes, expected_dk: bytes) -> bool:
       dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
       return hmac.compare_digest(dk, expected_dk)
   ```
   > [!TIP]
   > Untuk aplikasi produksi baru, **Argon2id** (misalnya lewat pustaka `argon2-cffi`) adalah pilihan utama yang direkomendasikan OWASP, diikuti `scrypt` dan `bcrypt`. Untuk integritas data non-password, gunakan `hashlib.sha256` atau `hashlib.sha3_256`.
5. **Prinsip perbaikan dan praktik terbaik:**
   - Hentikan penggunaan **MD5** dan **SHA-1** untuk semua tujuan keamanan (integritas, tanda tangan, token, maupun kata sandi).
   - Untuk **kata sandi**, wajib gunakan fungsi derivasi kunci yang lambat dan *memory-hard* (**Argon2id** / **scrypt** / **bcrypt**) disertai *salt* acak unik minimal 16 byte per pengguna.
   - Untuk **autentikasi pesan**, gunakan **HMAC-SHA256** (`hmac.new(..., hashlib.sha256)`), bukan `hash(secret + message)` yang rentan terhadap *length extension* pada hash berbasis Merkle–Damgård.
6. **Checklist verifikasi/regresi:**
   - [ ] Pindai basis kode untuk menghilangkan `hashlib.md5` dan `hashlib.sha1` pada alur keamanan.
   - [ ] Uji pembuatan hash untuk kata sandi yang sama dua kali dan pastikan hasilnya berbeda (membuktikan *salt* unik bekerja).
   - [ ] Verifikasi parameter KDF (`n/r/p` pada `scrypt` atau memori/iterasi pada Argon2id) sesuai rekomendasi OWASP tanpa mengganggu SLA layanan.
7. **Referensi standar:**
   - **CWE-328:** Use of Weak Hash
   - **CWE-759:** Use of a One-Way Hash without a Salt
   - **CWE-916:** Use of Password Hash With Insufficient Computational Effort
   - **OWASP Password Storage Cheat Sheet**

---

## 6. Hardcoded Key

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Hardcoded Key** | `AES_KEY = b"kunci_statis_32_byte_di_kode____"` | Muat kunci dari *environment variable* / KMS (`os.environ`), validasi panjang 32 byte, dan *fail-closed* bila kosong | Pisahkan material kunci dari kode sumber dan kontainer; gunakan kunci acak 256-bit yang dikelola secara terpisah serta dukung rotasi kunci (`kid`). | Jalankan *secret scanner* di repositori dan pastikan aplikasi menolak berjalan jika variabel kunci lingkungan tidak diatur. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Hardcoded Cryptographic Key (Kunci Kriptografi Tertanam di Kode).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Kunci kriptografi yang ditulis langsung dalam kode sumber akan menyebar ke seluruh salinan repositori, log CI/CD, *container image*, dan tim pengembang. Dalam CTF Attack & Defense, jika tim lawan memperoleh salinan kode layanan dasar (*base service*), kunci yang tertanam otomatis sama untuk semua tim sehingga seluruh enkripsi dan tanda tangan token langsung tidak berguna.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   from cryptography.hazmat.primitives.ciphers.aead import AESGCM

   # Tidak aman: kunci AES 256-bit ditulis langsung di kode sumber
   SECRET_KEY = b"0123456789abcdef0123456789abcdef"
   cipher = AESGCM(SECRET_KEY)
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import base64, os
   from cryptography.hazmat.primitives.ciphers.aead import AESGCM

   def muat_kunci_aes() -> AESGCM:
       # Aman: muat kunci acak dari environment/secret manager, fail-closed jika absen
       raw_b64 = os.environ.get("APP_AES_KEY_B64")
       if not raw_b64:
           raise RuntimeError("APP_AES_KEY_B64 belum dikonfigurasi")
       key = base64.b64decode(raw_b64)
       if len(key) != 32:  # Wajib 256-bit (32 byte)
           raise RuntimeError("Panjang kunci AES harus tepat 32 byte")
       return AESGCM(key)
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Bangkitkan kunci secara acak dengan CSPRNG (`secrets.token_bytes(32)`) per lingkungan (*dev/staging/prod*) dan per instansi layanan.
   - Simpan kunci di *secret manager* (Vault/KMS) atau berkas rahasia berizin `0600` yang tidak pernah di-commit ke Git (`.gitignore`).
   - Pisahkan kunci berdasarkan tujuan (*key separation*): gunakan kunci berbeda untuk enkripsi data, penandatanganan sesi, dan HMAC, atau turunkan sub-kunci terpisah memakai **HKDF**.
   - Terapkan penanda versi kunci (*Key ID / `kid`*) agar rotasi kunci dapat dilakukan tanpa memutus layanan.
6. **Checklist verifikasi/regresi:**
   - [ ] Pastikan tidak ada kunci enkripsi, rahasia JWT, atau kunci HMAC di kode sumber maupun berkas `.env` yang ikut ter-commit.
   - [ ] Uji startup layanan tanpa variabel kunci lingkungan dan pastikan aplikasi langsung gagal aman (*fail-closed*), tidak memakai nilai default.
   - [ ] Pastikan kunci yang dipakai di lingkungan produksi/turnamen berbeda dari kunci contoh di repositori awal.
7. **Referensi standar:**
   - **CWE-321:** Use of Hard-coded Cryptographic Key
   - **CWE-798:** Use of Hard-coded Credentials
   - **OWASP Key Management Cheat Sheet**

---

## 7. Timing Leak

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Timing Leak** | `return sig_klien == sig_valid` | `return hmac.compare_digest(sig_klien, sig_valid)` | Gunakan perbandingan waktu konstan (*constant-time comparison*) untuk membandingkan HMAC, tanda tangan, token API, dan hash rahasia. | Audit semua pembandingan rahasia agar memakai `hmac.compare_digest` (Python) / `crypto.timingSafeEqual` (Node.js) / `CRYPTO_memcmp` (C). |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Timing Leak (*Observable Timing Discrepancy / Timing Side-Channel*).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Operator perbandingan standar (`==`, `strcmp`, `memcmp`) berhenti segera setelah menemukan byte pertama yang berbeda (*early exit*). Perbedaan waktu eksekusi dalam skala mikrodetik—terutama pada jaringan lokal berlatensi rendah seperti arena CTF Attack & Defense—dapat diukur secara statistik untuk menebak nilai HMAC atau token rahasia satu byte demi satu byte.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import hashlib, hmac

   def verifikasi_webhook(secret: bytes, body: bytes, sig_hex: str) -> bool:
       expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
       # Tidak aman: operator '==' berhenti lebih awal pada karakter pertama yang berbeda
       return sig_hex == expected
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import hashlib, hmac

   def verifikasi_webhook(secret: bytes, body: bytes, sig_hex: str) -> bool:
       expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
       # Aman: perbandingan waktu konstan terhadap dua string/bytes HMAC
       return hmac.compare_digest(sig_hex, expected)
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Selalu gunakan fungsi perbandingan waktu konstan: `hmac.compare_digest()` (Python), `crypto.timingSafeEqual()` (Node.js), `subtle.ConstantTimeCompare()` (Go), atau `CRYPTO_memcmp()` (OpenSSL/C).
   - Untuk autentikasi login, hindari perbedaan waktu yang mencolok antara "pengguna tidak ditemukan" dan "kata sandi salah" (misalnya lakukan proses KDF dummy bila akun tidak ditemukan) serta terapkan *rate limiting*.
   - Gunakan pustaka kriptografi standar yang sudah menerapkan algoritma waktu konstan untuk operasi kunci privat/simetris—jangan menulis implementasi primitif kriptografi sendiri.
6. **Checklist verifikasi/regresi:**
   - [ ] Audit seluruh endpoint verifikasi HMAC, *webhook signature*, API key, dan CSRF token agar menggunakan fungsi *constant-time comparison*.
   - [ ] Pastikan tidak ada pengecekan awal manual per karakter sebelum memanggil `compare_digest`.
   - [ ] Pastikan kedua argumen yang diteruskan ke `hmac.compare_digest` memiliki tipe yang konsisten (`bytes` dengan `bytes`, atau `str` ASCII dengan `str` ASCII).
7. **Referensi standar:**
   - **CWE-208:** Observable Timing Discrepancy
   - **OWASP Top 10 (2021):** A02:2021 – Cryptographic Failures

---

## 8. Insecure Key Exchange

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Insecure Key Exchange** | `ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE` atau kirim kunci lewat kanal teks biasa | Gunakan **TLS 1.3** dengan verifikasi sertifikat & hostname penuh (`ssl.create_default_context()`) atau ECDHE (X25519) terautentikasi + HKDF | Jangan pernah bertukar kunci tanpa autentikasi lawan bicara; andalkan TLS 1.3 terverifikasi (bukan protokol pertukaran kunci buatan sendiri) untuk mencegah *Man-in-the-Middle*. | Uji koneksi ke sertifikat *self-signed*/salah hostname dan pastikan klien menolaknya; verifikasi protokol minimal TLS 1.2/1.3. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Insecure Key Exchange (Pertukaran Kunci Tanpa Autentikasi / Tanpa Enkripsi / Verifikasi Sertifikat Dinonaktifkan).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Mengirim kunci simetris melalui jaringan teks biasa (*plaintext*), memakai Diffie-Hellman anonim tanpa autentikasi identitas, atau mematikan verifikasi sertifikat TLS memungkinkan pihak di tengah jalur jaringan (*Man-in-the-Middle / MitM*) mencegat, mengganti kunci, dan membaca atau memodifikasi seluruh komunikasi rahasia antar layanan.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```python
   import socket, ssl

   def hubungkan_layanan(host: str, port: int):
       # Tidak aman: menonaktifkan verifikasi sertifikat dan hostname (rentan MitM)
       ctx = ssl.create_default_context()
       ctx.check_hostname = False
       ctx.verify_mode = ssl.CERT_NONE
       sock = socket.create_connection((host, port), timeout=5)
       return ctx.wrap_socket(sock, server_hostname=host)
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```python
   import socket, ssl

   def hubungkan_layanan(host: str, port: int, ca_file: str | None = None):
       # Aman: TLS 1.3 (ephemeral ECDHE + AEAD) dengan verifikasi sertifikat & hostname penuh
       ctx = ssl.create_default_context(cafile=ca_file)
       ctx.minimum_version = ssl.TLSVersion.TLSv1_3
       ctx.check_hostname = True
       ctx.verify_mode = ssl.CERT_REQUIRED
       sock = socket.create_connection((host, port), timeout=5)
       return ctx.wrap_socket(sock, server_hostname=host)
   ```
   > [!IMPORTANT]
   > Jika skenario benar-benar mengharuskan pertukaran kunci tingkat aplikasi (bukan TLS), gunakan **X25519 ephemeral (ECDHE)** yang **diautentikasi** dengan tanda tangan digital (**Ed25519**) atau sertifikat pra-terpercaya, lalu turunkan kunci sesi menggunakan **HKDF-SHA256**—jangan pernah memakai Diffie-Hellman polos tanpa autentikasi maupun parameter prima kecil (< 2048-bit).
5. **Prinsip perbaikan dan praktik terbaik:**
   - **Jangan merancang protokol pertukaran kunci sendiri**; gunakan **TLS 1.3** (yang secara bawaan menjamin *Perfect Forward Secrecy* lewat ECDHE dan *AEAD*).
   - Jangan pernah menonaktifkan validasi sertifikat (`verify=False`, `CERT_NONE`, `InsecureSkipVerify: true`) di lingkungan produksi maupun pengujian integrasi—gunakan CA internal khusus (`cafile=...`) bila memakai sertifikat privat.
   - Untuk komunikasi antar-microservice yang sangat sensitif, terapkan **mTLS** (*mutual TLS*) agar klien dan server saling mengautentikasi.
6. **Checklist verifikasi/regresi:**
   - [ ] Pindai basis kode untuk memastikan tidak ada `CERT_NONE`, `check_hostname = False`, `verify=False`, atau protokol usang (`SSLv3`, `TLSv1.0`, `TLSv1.1`).
   - [ ] Uji koneksi terhadap server dengan sertifikat kedaluwarsa, CA tidak tepercaya, atau *hostname* tidak cocok; pastikan koneksi ditolak (`ssl.SSLCertVerificationError`).
   - [ ] Verifikasi versi TLS yang dinegosiasikan minimal **TLS 1.2** (utamakan **TLS 1.3**) dengan *cipher suite* AEAD + PFS.
7. **Referensi standar:**
   - **CWE-295:** Improper Certificate Validation
   - **CWE-319:** Cleartext Transmission of Sensitive Information
   - **CWE-326:** Inadequate Encryption Strength
   - **OWASP Transport Layer Security Cheat Sheet**

---

## Ringkasan Pemilihan Primitif Kriptografi Modern

Gunakan tabel acuan cepat ini saat melakukan *code review* atau *patching* layanan:

| Kebutuhan Keamanan | Hindari (Tidak Aman / Usang) | Rekomendasi Standar |
| :--- | :--- | :--- |
| **Angka Acak & Token** | `random`, `rand()`, timestamp | `secrets` / `os.urandom` (CSPRNG) |
| **Enkripsi Simetris** | AES-ECB, DES/3DES, RC4, CBC tanpa MAC | **AES-256-GCM** atau **ChaCha20-Poly1305** (AEAD) |
| **Hashing Kata Sandi** | MD5, SHA-1, SHA-256 polos tanpa *salt* | **Argon2id**, **scrypt**, atau **bcrypt** + *salt* acak |
| **Autentikasi Pesan / Integritas** | `hash(key + msg)`, CRC32, MD5 | **HMAC-SHA256** + `hmac.compare_digest` |
| **Tanda Tangan Digital** | RSA tanpa padding aman / < 2048-bit | **Ed25519** atau **ECDSA (P-256)** |
| **Pertukaran Kunci & Kanal** | DH anonim, HTTP polos, `verify=False` | **TLS 1.3** (atau X25519 + Ed25519 + HKDF-SHA256) |
