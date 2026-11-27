# Panduan Secure Coding: Reverse Engineering (CTF Attack & Defense)

> [!NOTE]
> Dokumen ini disusun khusus untuk pelatihan **CTF Attack & Defense** dengan fokus pada **kelemahan desain, perbaikan defensif (*secure design & patching*), dan verifikasi regresi** bagi pengembang junior. Seluruh contoh bersifat edukatif, minimal, dan tidak menyertakan langkah pembongkaran biner secara operasional maupun *payload* eksploitasi.

## Daftar Isi

1. [Hardcoded Secret](#1-hardcoded-secret)
2. [Obfuscation yang Lemah](#2-obfuscation-yang-lemah)
3. [Anti-Debug yang Salah Konfigurasi](#3-anti-debug-yang-salah-konfigurasi)
4. [Penanganan Input Biner yang Tidak Aman](#4-penanganan-input-biner-yang-tidak-aman)
5. [Validasi Lisensi / Flag yang Lemah](#5-validasi-lisensi--flag-yang-lemah)

---

## 1. Hardcoded Secret

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Hardcoded Secret** | `const char *KEY = "rahasia-prod";` di dalam kode biner | Muat kunci saat *runtime* dari *environment variable* / berkas rahasia berizin `0600` (atau simpan di server tepercaya) | Pisahkan rahasia (kunci API, kredensial, kunci penandatangan) dari kode sumber dan artefak biner; simpan hanya di konfigurasi lingkungan yang terlindungi. | Pindai repositori dan biner hasil kompilasi (mis. pemindaian rahasia CI/CD & audit string statis) untuk memastikan nol rahasia tertanam. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Hardcoded Secret (Kredensial / Kunci Rahasia Tertanam di Biner).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Setiap biner atau aplikasi klien yang didistribusikan ke pengguna harus dianggap dapat dibaca seluruh isinya. Jika kunci API, kata sandi admin, atau kunci enkripsi ditulis langsung di dalam kode sumber, rahasia tersebut akan ikut masuk ke biner hasil kompilasi maupun riwayat Git. Begitu biner tersebar, rahasia langsung bocor dan sulit dicabut tanpa merilis ulang seluruh biner.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```c
   #include <stdio.h>
   #include <string.h>

   // Tidak aman: kunci rahasia tertanam langsung di segmen data biner
   static const char *ADMIN_SECRET = "prod-master-key-2026";

   int autentikasi_layanan(const char *token) {
       return strcmp(token, ADMIN_SECRET) == 0;
   }
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```c
   #include <openssl/crypto.h>
   #include <stdlib.h>
   #include <string.h>

   int autentikasi_layanan(const char *token) {
       // Aman: rahasia dimuat saat runtime dari lingkungan terproteksi di server
       const char *secret = getenv("SERVICE_AUTH_SECRET");
       if (secret == NULL || token == NULL) {
           return 0; // Fail-closed jika konfigurasi belum tersedia
       }
       size_t s_len = strlen(secret);
       size_t t_len = strlen(token);
       if (s_len == 0 || s_len != t_len) {
           return 0;
       }
       return CRYPTO_memcmp(token, secret, s_len) == 0;
   }
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - **Jangan pernah** menanamkan kata sandi, kunci privat, token API, atau *salt* rahasia di dalam biner klien maupun kode sumber.
   - Untuk layanan server, muat rahasia dari *secret manager*, *environment variable*, atau berkas konfigurasi terpisah dengan izin ketat (`chmod 600`, milik pengguna layanan saja).
   - Pastikan aplikasi bersikap *fail-closed* (menolak berjalan/menolak akses) jika rahasia lingkungan tidak ditemukan—jangan sediakan nilai *fallback* default di kode.
   - Terapkan rotasi kunci berkala dan gunakan pemindai rahasia (*secret scanner*) di *pre-commit* maupun CI/CD.
6. **Checklist verifikasi/regresi:**
   - [ ] Jalankan pemindai rahasia pada repositori kode (mis. `gitleaks` / `trufflehog`) untuk memastikan tidak ada kredensial di kode maupun riwayat commit.
   - [ ] Lakukan audit defensif terhadap biner hasil kompilasi untuk memastikan tidak ada string kredensial/kunci produksi yang ikut terkompilasi.
   - [ ] Uji perilaku layanan ketika variabel lingkungan rahasia dikosongkan dan pastikan sistem menolak akses secara aman (*fail-closed*).
7. **Referensi standar:**
   - **CWE-798:** Use of Hard-coded Credentials
   - **CWE-321:** Use of Hard-coded Cryptographic Key
   - **OWASP Top 10 (2021):** A07:2021 – Identification and Authentication Failures
   - **OWASP Secrets Management Cheat Sheet**

---

## 2. Obfuscation yang Lemah

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Weak Obfuscation** | Menyembunyikan rahasia dengan XOR konstanta (`c ^ 0x42`) di klien | Pindahkan verifikasi rahasia ke server dan simpan hanya *salted cryptographic hash* (PBKDF2/Argon2) | Jangan mengandalkan *obfuscation* atau penyandian yang dapat dibalik (*reversible*) sebagai mekanisme keamanan (*security through obscurity*). | Pastikan tidak ada rahasia produksi yang "disamarkan" dengan XOR/Base64/ROT; pastikan verifikasi menggunakan fungsi hash kriptografis satu arah yang teruji. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Obfuscation yang Lemah (*Security Through Obscurity*).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Mengaburkan data dengan teknik sederhana seperti Base64, XOR kunci statis, pembalikan string, atau pengacakan alur kode hanya memperlambat pembacaan sekilas, bukan memberikan perlindungan kriptografis. Karena kunci dan algoritma pembaliknya berada di dalam biner yang sama, siapa pun yang memiliki biner tersebut tetap dapat memulihkan rahasia aslinya.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```c
   #include <stddef.h>
   #include <string.h>

   // Tidak aman: rahasia hanya disamarkan dengan XOR byte konstan (mudah dibalik)
   static const unsigned char OBF_KEY[] = {0x31, 0x27, 0x21, 0x30, 0x27, 0x36};

   int cek_akses(const char *input) {
       if (strlen(input) != sizeof(OBF_KEY)) return 0;
       for (size_t i = 0; i < sizeof(OBF_KEY); i++) {
           if (((unsigned char)input[i] ^ 0x42) != OBF_KEY[i]) return 0;
       }
       return 1;
   }
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```c
   #include <openssl/crypto.h>
   #include <openssl/evp.h>
   #include <stddef.h>
   #include <string.h>

   // Aman: tidak menyimpan rahasia asli/ter-obfuscate; hanya menyimpan salt & hash satu arah
   int verifikasi_kata_sandi(
       const char *input,
       const unsigned char *salt, size_t salt_len,
       const unsigned char *expected_hash, size_t hash_len
   ) {
       unsigned char derived[32];
       if (hash_len != sizeof(derived) || input == NULL) {
           return 0;
       }
       // Gunakan KDF standar (PBKDF2-HMAC-SHA256 atau Argon2id) di sisi server
       if (PKCS5_PBKDF2_HMAC(
               input, (int)strlen(input),
               salt, (int)salt_len,
               600000, EVP_sha256(),
               sizeof(derived), derived) != 1) {
           return 0;
       }
       int cocok = (CRYPTO_memcmp(derived, expected_hash, sizeof(derived)) == 0);
       OPENSSL_cleanse(derived, sizeof(derived));
       return cocok;
   }
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Terapkan **Prinsip Kerckhoffs**: keamanan sistem harus bergantung pada kerahasiaan kunci yang disimpan aman di server, bukan pada kerahasiaan algoritma atau teknik *obfuscation* di biner klien.
   - Jangan gunakan algoritma kustom, XOR statis, atau *encoding* (Base64/Hex) untuk menggantikan enkripsi atau *hashing*.
   - Untuk verifikasi kata sandi atau token, simpan hanya hash satu arah dengan *salt* acak unik menggunakan KDF modern (**Argon2id**, **scrypt**, atau **PBKDF2-HMAC-SHA256**).
   - Pindahkan seluruh logika rahasia, otorisasi, dan validasi bisnis kritis ke server yang berada di bawah kendali pertahanan.
6. **Checklist verifikasi/regresi:**
   - [ ] Audit kode untuk mencari operasi XOR statis, konstanta array tersamarkan, atau kriptografi buatan sendiri (*homegrown crypto*) yang melindungi kredensial.
   - [ ] Pastikan biner klien tidak menyimpan data sensitif maupun kunci simetris yang seharusnya hanya berada di server.
   - [ ] Verifikasi penggunaan pustaka kriptografi standar (OpenSSL, libsodium) dengan parameter KDF yang direkomendasikan OWASP.
7. **Referensi standar:**
   - **CWE-656:** Reliance on Security Through Obscurity
   - **CWE-327:** Use of a Broken or Risky Cryptographic Algorithm
   - **OWASP Top 10 (2021):** A02:2021 – Cryptographic Failures
   - **OWASP Password Storage Cheat Sheet**

---

## 3. Anti-Debug yang Salah Konfigurasi

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Misconfigured Anti-Debug** | Menjadikan `ptrace(PTRACE_TRACEME)` satu-satunya proteksi rahasia klien atau *fail-open* saat gagal | Pindahkan kontrol akses/rahasia ke server, gunakan *fail-closed*, dan terapkan kebersihan *release build* (strip simbol debug, `-DNDEBUG`) | Anti-debug di sisi klien tidak dapat menggantikan kontrol keamanan server; salah konfigurasi justru merusak keandalan layanan (*SLA*) atau memberi rasa aman palsu. | Pastikan biner produksi dibangun tanpa kode debug aktif, simbol debug dipisahkan, dan seluruh keputusan otorisasi dilakukan di server. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Anti-Debug yang Salah Konfigurasi & Ketergantungan Keamanan pada Klien (*Misconfigured Anti-Debugging / Active Debug Code*).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Ada dua kesalahan desain yang sering terjadi pada pengembang junior:
   - **Rasa aman palsu (*false sense of security*):** Menganggap cek `ptrace` atau pengecekan waktu (*timing check*) di sisi klien cukup untuk melindungi data rahasia atau melewati kebutuhan otorisasi server, padahal lingkungan eksekusi klien sepenuhnya dikendalikan pengguna.
   - **Fail-open & gangguan ketersediaan (*SLA*):** Pengecekan anti-debug yang salah dikonfigurasi dapat gagal terbuka (tetap melanjutkan eksekusi rahasia saat deteksi terjadi) atau justru memicu *false positive* di lingkungan produksi/kontainer/alat pemantauan resmi sehingga layanan mati sendiri, atau meninggalkan mode *debug* (`#ifdef DEBUG`) aktif di rilis produksi.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```c
   #include <stdio.h>
   #include <sys/ptrace.h>

   void jalankan_fitur_privat(void) {
       // Tidak aman: mengandalkan anti-debug klien sebagai pengaman,
       // dan bersikap fail-open (hanya mencetak peringatan lalu tetap berjalan)
       if (ptrace(PTRACE_TRACEME, 0, 1, 0) == -1) {
           puts("Peringatan: lingkungan debug terdeteksi");
       }
       #ifdef DEBUG
       puts("[DEBUG] Kunci internal aktif"); // Berbahaya jika flag DEBUG terbawa ke produksi
       #endif
       tampilkan_data_internal();
   }
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```c
   #include <stdio.h>

   // Aman: tidak bergantung pada anti-debug klien; otorisasi diverifikasi oleh server tepercaya
   // dan rilis produksi dikompilasi dengan -DNDEBUG serta simbol debug dipisahkan.
   int jalankan_fitur_privat(const char *session_token) {
       if (session_token == NULL || !verifikasi_sesi_di_server(session_token)) {
           // Fail-closed: tolak akses bila otorisasi server gagal
           fprintf(stderr, "Akses ditolak.\n");
           return -1;
       }
       return ambil_data_dari_server(session_token);
   }
   ```
   *(Untuk kebersihan build rilis di `Makefile`: kompilasi dengan `-DNDEBUG` agar kode debug/assertion tidak aktif di produksi, lalu simpan simbol debug di berkas terpisah menggunakan `objcopy --only-keep-debug` sebelum melakukan `strip` pada biner distribusi.)*
5. **Prinsip perbaikan dan praktik terbaik:**
   - Perlakukan **anti-debug/anti-tampering** hanya sebagai lapisan tambahan (*defense-in-depth*) pada aplikasi khusus, **bukan** sebagai pengganti autentikasi dan otorisasi di sisi server.
   - Selalu terapkan desain **fail-closed**: ketika pemeriksaan keamanan gagal, hentikan aksi secara aman tanpa membocorkan informasi internal.
   - Pastikan seluruh kode *debug*, endpoint diagnostik, log sensitif, dan *backdoor* pengujian dinonaktifkan total pada *release build* (`-DNDEBUG`).
   - Pisahkan simbol debug (*separate debuginfo*) agar tim pertahanan tetap bisa menganalisis *crash dump* internal tanpa menyertakan nama fungsi/variabel internal ke biner yang dibagikan.
6. **Checklist verifikasi/regresi:**
   - [ ] Pastikan tidak ada rahasia atau keputusan otorisasi kritis yang hanya dilindungi oleh cek anti-debug di sisi klien.
   - [ ] Verifikasi skrip *build* produksi menyertakan `-DNDEBUG` dan tidak menyertakan flag `-DDEBUG` atau log diagnostik sensitif.
   - [ ] Periksa biner rilis dengan `file ./app` untuk memastikan status `stripped` (simbol debug sudah dipisahkan ke artefak internal).
   - [ ] Pastikan layanan berjalan stabil (tidak *crash* / *false positive*) saat dijalankan di lingkungan kontainer atau sistem pemantauan resmi.
7. **Referensi standar:**
   - **CWE-602:** Client-Side Enforcement of Server-Side Security
   - **CWE-636:** Not Failing Securely ('Fail Open')
   - **CWE-489:** Active Debug Code
   - **OWASP MASVS:** MASVS-RESILIENCE (Resilience Against Reverse Engineering)

---

## 4. Penanganan Input Biner yang Tidak Aman

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Unsafe Binary Input Parsing** | `fread(&hdr, sizeof(hdr), 1, fp)` lalu `malloc(hdr.len)` tanpa cek `magic`, ukuran, atau *return value* | Baca byte mentah terstruktur, konversi *endianness* eksplisit, cek `magic`, versi, batas `len`, dan hasil `fread` | Perlakukan setiap berkas/paket biner sebagai data tak terpercaya: validasi *header*, *endianness*, panjang maksimum, dan jumlah byte terbaca sebelum alokasi memori. | Uji parser dengan berkas terpotong (*truncated*), panjang `0`, panjang sangat besar, dan *magic bytes* salah di bawah AddressSanitizer + UBSan. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Penanganan Input Biner yang Tidak Aman (*Unsafe Binary File / Protocol Parsing*).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Banyak biner pada CTF maupun sistem nyata memproses format biner kustom (paket jaringan, berkas arsip, header gambar). Membaca langsung ke `struct` C dan mempercayai field panjang (*length field*) tanpa validasi menyebabkan kesalahan *struct padding/endianness*, *integer overflow*, alokasi memori raksasa (*OOM / DoS*), pembacaan data tak terinisialisasi, atau *heap buffer overflow*.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```c
   #include <stdint.h>
   #include <stdio.h>
   #include <stdlib.h>

   typedef struct { uint32_t magic; uint32_t len; } Header;

   char *baca_paket(FILE *fp) {
       Header hdr;
       // Tidak aman: mengabaikan return value fread, endianness, magic, dan batas len
       fread(&hdr, sizeof(hdr), 1, fp);
       char *buf = (char *)malloc(hdr.len);
       fread(buf, 1, hdr.len, fp);
       return buf;
   }
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```c
   #include <arpa/inet.h>
   #include <stdint.h>
   #include <stdio.h>
   #include <stdlib.h>
   #include <string.h>

   #define EXPECTED_MAGIC 0x504B5431U  /* "PKT1" */
   #define MAX_PAYLOAD_LEN 65536U

   char *baca_paket(FILE *fp, uint32_t *out_len) {
       unsigned char raw_hdr[8];
       if (fp == NULL || out_len == NULL) {
           return NULL;
       }
       // Aman: baca ukuran header pasti (tanpa bergantung pada struct padding)
       if (fread(raw_hdr, 1, sizeof(raw_hdr), fp) != sizeof(raw_hdr)) {
           return NULL;
       }

       uint32_t net_magic, net_len;
       memcpy(&net_magic, raw_hdr, 4);
       memcpy(&net_len, raw_hdr + 4, 4);

       // Aman: konversi endianness eksplisit (network byte order -> host)
       uint32_t magic = ntohl(net_magic);
       uint32_t len = ntohl(net_len);

       if (magic != EXPECTED_MAGIC || len == 0 || len > MAX_PAYLOAD_LEN) {
           return NULL;
       }

       char *buf = (char *)malloc((size_t)len + 1);
       if (buf == NULL) {
           return NULL;
       }
       // Aman: pastikan seluruh byte payload benar-benar terbaca
       if (fread(buf, 1, len, fp) != len) {
           free(buf);
           return NULL;
       }
       buf[len] = '\0';
       *out_len = len;
       return buf;
   }
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - **Jangan baca biner mentah langsung ke `struct` C** karena *alignment/padding* dan *endianness* berbeda antar arsitektur/compiler; baca sebagai array byte lalu parse bidang per bidang menggunakan tipe lebar tetap (`uint8_t`, `uint16_t`, `uint32_t`).
   - Selalu periksa nilai kembali dari `fread`/`read`/`recv` terhadap jumlah byte yang diharapkan.
   - Validasi seluruh *magic bytes*, nomor versi, dan batas atas/bawah ukuran payload sebelum melakukan `malloc`.
   - Untuk format kompleks, pertimbangkan format serialisasi terstandardisasi dengan parser aman (seperti **Protocol Buffers** atau **CBOR**) ketimbang membuat parser biner manual.
6. **Checklist verifikasi/regresi:**
   - [ ] Uji parser dengan berkas kosong, berkas terpotong di tengah *header* maupun *payload*, serta *magic bytes* tidak sah.
   - [ ] Uji nilai `len = 0`, `len = MAX_PAYLOAD_LEN + 1`, dan `len = 0xFFFFFFFF` untuk memastikan tidak terjadi alokasi berlebih atau *overflow*.
   - [ ] Jalankan *fuzz testing* (mis. `libFuzzer` / `AFL++`) terhadap fungsi parser dengan `-fsanitize=address,undefined` dan pastikan nol *crash* serta nol kebocoran memori.
7. **Referensi standar:**
   - **CWE-20:** Improper Input Validation
   - **CWE-125 / CWE-787:** Out-of-bounds Read / Out-of-bounds Write
   - **CWE-190:** Integer Overflow or Wraparound
   - **SEI CERT C:** FIO34-C & EXP42-C

---

## 5. Validasi Lisensi / Flag yang Lemah

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Weak License / Flag Validation** | Validasi kunci lewat rumus aritmetika sederhana (`sum == 500`) atau perbandingan karakter yang berhenti dini | Verifikasi tanda tangan digital asimetris (Ed25519/ECDSA) dengan kunci publik saja di klien, atau verifikasi HMAC/hash *constant-time* di server | Jangan gunakan algoritma validasi yang dapat dibalik/ditebak; gunakan tanda tangan kriptografis asimetris (untuk lisensi *offline*) dan perbandingan waktu konstan dengan pesan galat seragam. | Uji lisensi/token yang diubah 1 bit, kedaluwarsa, atau tidak cocok panjangnya; pastikan ditolak dengan pesan seragam tanpa bocoran posisi kesalahan. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Validasi Lisensi / Flag / Token yang Lemah (*Weak Authenticity Check & Side-Channel Leak*).
2. **Mengapa berbahaya dari sudut pandang pertahanan:**
   - **Rumus validasi deterministik/sederhana:** Jika kunci lisensi hanya diperiksa berdasarkan rumus matematika sederhana (mis. jumlah ASCII, modulo, atau pola karakter tertentu), kunci yang sah dapat dibuat secara tak terbatas tanpa otorisasi penerbit.
   - **Kebocoran umpan balik & *timing side-channel*:** Pembandingan string karakter demi karakter yang langsung berhenti saat ketidaksesuaian pertama (atau mencetak pesan rinci seperti *"karakter ke-4 salah"*) membocorkan informasi bagian mana yang benar.
   - **Kunci simetris di klien:** Jika verifikasi lisensi *offline* memakai HMAC dengan kunci rahasia yang ditanam di aplikasi klien, siapa pun yang membaca kunci tersebut dapat menandatangani lisensi palsu.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```c
   #include <stdio.h>
   #include <string.h>

   // Tidak aman: validasi hanya mengandalkan jumlah karakter sederhana (mudah dipalsukan)
   // dan memberi pesan galat terperinci
   int cek_lisensi(const char *kode) {
       int total = 0;
       if (strlen(kode) != 8) {
           puts("Gagal: panjang harus 8 karakter");
           return 0;
       }
       for (int i = 0; i < 8; i++) {
           total += (unsigned char)kode[i];
       }
       return total == 640;
   }
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```c
   #include <openssl/evp.h>
   #include <stddef.h>

   // Aman (untuk verifikasi offline): aplikasi hanya menyimpan KUNCI PUBLIK Ed25519.
   // Kunci privat penandatanganan hanya disimpan secara offline/aman oleh penerbit lisensi.
   int verifikasi_lisensi_ed25519(
       const unsigned char *pub_key_32b,
       const unsigned char *data_lisensi, size_t data_len,
       const unsigned char *tanda_tangan, size_t sig_len
   ) {
       if (!pub_key_32b || !data_lisensi || !tanda_tangan || sig_len != 64) {
           return 0;
       }
       EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub_key_32b, 32);
       if (!pkey) return 0;

       EVP_MD_CTX *ctx = EVP_MD_CTX_new();
       int valid = 0;
       if (ctx && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) == 1) {
           valid = (EVP_DigestVerify(ctx, tanda_tangan, sig_len, data_lisensi, data_len) == 1);
       }
       EVP_MD_CTX_free(ctx);
       EVP_PKEY_free(pkey);
       return valid;
   }
   ```
   > [!IMPORTANT]
   > Selain memeriksa tanda tangan digital, pastikan aplikasi juga memvalidasi isi terstruktur di dalam `data_lisensi` (misalnya `product_id`, `user_id`, dan tanggal `expires_at`). Untuk validasi *flag* atau token rahasia yang berjalan di **server**, selalu gunakan perbandingan waktu konstan (`CRYPTO_memcmp` / `hmac.compare_digest`) dan pesan galat generik (*"Tidak valid"*).
5. **Prinsip perbaikan dan praktik terbaik:**
   - **Untuk validasi *offline* (lisensi):** Gunakan **tanda tangan digital asimetris** (**Ed25519** atau **ECDSA P-256**). Biner klien hanya memuat *public key* untuk verifikasi, sedangkan *private key* untuk menerbitkan lisensi tetap berada sepenuhnya di server/HSM penerbit.
   - **Untuk validasi *online* (flag/token/sesi):** Lakukan seluruh verifikasi di sisi server dengan perbandingan waktu konstan (*constant-time comparison*) agar kebal terhadap *timing attack*.
   - Kembalikan pesan galat yang seragam (*generic error message*) tanpa mengungkap alasan spesifik kegagalan (misalnya panjang, posisi karakter, atau format internal).
   - Sertakan metadata pengikat konteks (masa berlaku, ID produk/pengguna, atau *nonce*) dalam payload yang ditandatangani untuk mencegah penggunaan ulang lintas layanan (*replay*).
6. **Checklist verifikasi/regresi:**
   - [ ] Pastikan tidak ada kunci privat (*private key*) yang ikut disertakan di biner klien—hanya kunci publik (*public key*).
   - [ ] Uji lisensi valid yang diubah 1 byte pada data maupun tanda tangannya; pastikan verifikasi selalu gagal.
   - [ ] Uji verifikasi token di server menggunakan *constant-time comparison* (`CRYPTO_memcmp` / `sodium_memcmp` / `hmac.compare_digest`), bukan `strcmp`/`memcmp`.
   - [ ] Pastikan respons kesalahan tidak membocorkan detail validasi internal (panjang, indeks karakter, atau status sebagian).
7. **Referensi standar:**
   - **CWE-345:** Insufficient Verification of Data Authenticity
   - **CWE-208:** Observable Timing Discrepancy
   - **CWE-209:** Generation of Error Message Containing Sensitive Information
   - **OWASP Top 10 (2021):** A02:2021 – Cryptographic Failures & A08:2021 – Software and Data Integrity Failures
