# Panduan Secure Coding: Pwn / Binary Exploitation (CTF Attack & Defense)

> [!NOTE]
> Dokumen ini disusun khusus untuk pelatihan **CTF Attack & Defense** dengan fokus pada **pencegahan, perbaikan kode (*patching*) C/C++, hardening kompilasi, dan verifikasi regresi** bagi pengembang junior. Seluruh contoh bersifat edukatif, minimal, dan tidak menyertakan *payload* eksploitasi maupun *ROP chain*.

## Daftar Isi

1. [Buffer Overflow](#1-buffer-overflow)
2. [Integer Overflow](#2-integer-overflow)
3. [Format String](#3-format-string)
4. [Use-After-Free (UAF)](#4-use-after-free-uaf)
5. [Double Free](#5-double-free)
6. [Heap Corruption](#6-heap-corruption)
7. [Stack Canary](#7-stack-canary)
8. [ASLR / NX / PIE (Hardening Biner)](#8-aslr--nx--pie-hardening-biner)
9. [Safe Memory Handling](#9-safe-memory-handling)
10. [Ringkasan Checklist Kompilasi & Verifikasi Biner](#ringkasan-checklist-kompilasi--verifikasi-biner)

---

## 1. Buffer Overflow

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Buffer Overflow** | `char buf[32]; scanf("%s", buf);` | `fgets(buf, sizeof(buf), stdin);` | Selalu batasi panjang pembacaan/penyalinan sesuai kapasitas buffer dan sisakan 1 byte untuk *null terminator*. | Kompilasi dengan `-fsanitize=address` lalu uji input lebih panjang dari ukuran buffer; pastikan tidak ada *out-of-bounds write*. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Buffer Overflow (Stack-based / Fixed-size Buffer Overflow).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Menulis data melebihi kapasitas array yang dialokasikan akan menimpa memori di sekitarnya (seperti variabel lokal lain atau informasi kontrol aliran eksekusi di *stack*). Akibatnya, layanan bisa langsung berhenti (*crash* / *Denial of Service*), data internal rusak, atau alur eksekusi program dialihkan secara tidak sah.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```c
   #include <stdio.h>

   void baca_nama(void) {
       char nama[32];
       // Tidak aman: tidak membatasi panjang masukan ke buffer 32 byte
       scanf("%s", nama);
       printf("Halo, %s\n", nama);
   }
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```c
   #include <stdio.h>
   #include <string.h>

   void baca_nama(void) {
       char nama[32];
       // Aman: membatasi pembacaan maksimum sizeof(nama) - 1 karakter + '\0'
       if (fgets(nama, sizeof(nama), stdin) == NULL) {
           return;
       }
       nama[strcspn(nama, "\n")] = '\0';
       printf("Halo, %s\n", nama);
   }
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Hindari fungsi C klasik tanpa batas panjang seperti `gets`, `strcpy`, `strcat`, `sprintf`, dan `scanf("%s", ...)`.
   - Gunakan alternatif berbatas panjang (`fgets`, `snprintf`) dan selalu pastikan buffer diakhiri `\0`.
   - Di C++, gunakan `std::string` dan `std::vector` alih-alih array karakter mentah (`char[]`).
   - Aktifkan `-D_FORTIFY_SOURCE=2` bersama `-O2` agar compiler menambahkan pemeriksaan ukuran buffer otomatis pada fungsi pustaka standar.
6. **Checklist verifikasi/regresi:**
   - [ ] Audit kode untuk menghilangkan `gets`, `strcpy`, `strcat`, `sprintf`, dan `scanf("%s")` tanpa lebar maksimum.
   - [ ] Kompilasi dan jalankan pengujian dengan AddressSanitizer (`-fsanitize=address`) menggunakan masukan yang jauh lebih panjang dari ukuran buffer.
   - [ ] Pastikan program memotong atau menolak masukan berlebih secara aman tanpa *crash*.
7. **Referensi standar:**
   - **CWE-120:** Buffer Copy without Checking Size of Input
   - **CWE-121:** Stack-based Buffer Overflow
   - **SEI CERT C:** STR31-C (Guarantee that storage for strings has sufficient space for character data and the null terminator)

---

## 2. Integer Overflow

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Integer Overflow** | `malloc(count * sizeof(Item))` tanpa cek luapan | Cek `count > MAX_ITEMS` dan `count > SIZE_MAX / sizeof(Item)` sebelum alokasi | Validasi batas atas dan cek luapan aritmetika (*overflow/underflow*) sebelum menghitung ukuran memori atau indeks array. | Kompilasi dengan `-fsanitize=undefined` dan uji nilai batas (`0`, negatif, nilai sangat besar) untuk memastikan semuanya ditolak aman. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Integer Overflow / Wraparound & Signedness Error.
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Ketika hasil perkalian atau penjumlahan melebihi kapasitas tipe bilangan bulat (misalnya 32-bit/64-bit), nilainya dapat berputar balik (*wrap around*) menjadi sangat kecil atau negatif. Jika nilai tersebut dipakai untuk `malloc()`, sistem akan mengalokasikan buffer yang jauh lebih kecil dari jumlah data yang akan disalin, sehingga memicu *heap buffer overflow*.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```c
   #include <stdlib.h>

   typedef struct { int id; char data[60]; } Item;

   Item *buat_daftar(size_t jumlah) {
       // Tidak aman: perkalian dapat meluap (overflow) menjadi ukuran kecil
       size_t total_bytes = jumlah * sizeof(Item);
       return (Item *)malloc(total_bytes);
   }
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```c
   #include <stdint.h>
   #include <stdlib.h>

   #define MAX_ITEMS 10000
   typedef struct { int id; char data[60]; } Item;

   Item *buat_daftar(size_t jumlah) {
       // Aman: batasi rentang bisnis dan cegah luapan perkalian sebelum alokasi
       if (jumlah == 0 || jumlah > MAX_ITEMS || jumlah > SIZE_MAX / sizeof(Item)) {
           return NULL;
       }
       return (Item *)calloc(jumlah, sizeof(Item));
   }
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Selalu gunakan tipe tak bertanda (`size_t`) untuk ukuran memori dan panjang array, serta tolak angka negatif sebelum konversi dari tipe bertanda (`int`).
   - Lakukan pengecekan batas (*precondition check*) sebelum operasi `+`, `-`, `*` atau gunakan *builtin* aman seperti `__builtin_mul_overflow()` / `__builtin_add_overflow()` pada GCC/Clang.
   - Terapkan batas atas yang masuk akal sesuai kebutuhan domain aplikasi (misalnya `MAX_ITEMS`).
   - Gunakan `calloc(n, size)` yang pada pustaka C modern sekaligus melindungi perkalian ukuran dan menginisialisasi memori ke nol.
6. **Checklist verifikasi/regresi:**
   - [ ] Kompilasi dengan `-fsanitize=undefined` (UBSan) dan `-Wconversion -Wsign-conversion`.
   - [ ] Uji kasus tepi (*edge cases*): `0`, `-1`, `INT_MAX`, `UINT_MAX`, dan nilai di sekitar batas maksimum domain.
   - [ ] Pastikan setiap nilai `NULL` dari fungsi alokasi ditangani dengan baik tanpa dereferensi.
7. **Referensi standar:**
   - **CWE-190:** Integer Overflow or Wraparound
   - **CWE-191:** Integer Underflow
   - **SEI CERT C:** INT30-C (Ensure that unsigned integer operations do not wrap) & INT32-C

---

## 3. Format String

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Format String** | `printf(pesan_pengguna);` | `printf("%s", pesan_pengguna);` atau `fputs(pesan_pengguna, stdout);` | String format pada keluarga `printf`/`syslog` harus selalu berupa literal konstan, bukan data dari pengguna. | Aktifkan `-Wformat -Wformat-security -Werror=format-security` saat kompilasi dan uji input berisi tanda persen (`%`) agar tercetak apa adanya. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Format String Vulnerability (Uncontrolled Format String).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Fungsi keluarga `printf`, `fprintf`, `snprintf`, dan `syslog` menafsirkan karakter `%` pada argumen formatnya. Jika data pengguna diteruskan langsung sebagai argumen format, fungsi tersebut dapat membaca nilai dari *stack*/memori (kebocoran alamat memori yang melemahkan ASLR), menyebabkan *crash*, atau bahkan menulis ke memori secara tidak sah.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```c
   #include <stdio.h>

   void catat_log(const char *pesan_pengguna) {
       // Tidak aman: masukan pengguna dijadikan string format langsung
       printf(pesan_pengguna);
   }
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```c
   #include <stdio.h>

   void catat_log(const char *pesan_pengguna) {
       // Aman: string format berupa literal statis "%s"
       printf("%s", pesan_pengguna);
   }
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Jangan pernah meneruskan variabel yang dapat dipengaruhi pengguna sebagai argumen format pertama pada `printf`, `fprintf`, `sprintf`, `snprintf`, `vprintf`, atau `syslog`.
   - Jika hanya mencetak teks biasa tanpa pemformatan, gunakan `puts()` atau `fputs()`.
   - Wajibkan flag compiler `-Wformat -Wformat-security -Werror=format-security` agar setiap pemanggilan tidak aman langsung menggagalkan proses *build*.
6. **Checklist verifikasi/regresi:**
   - [ ] Pastikan *build* bersih dengan `-Wformat=2 -Werror=format-security`.
   - [ ] Uji fungsi cetak/log dengan masukan yang mengandung karakter `%` dan huruf alfabet; pastikan seluruh karakter tampil secara harfiah sebagai teks biasa.
   - [ ] Audit pemanggilan wrapper logging kustom dan tambahkan atribut `__attribute__((format(printf, ...)))` agar compiler dapat memeriksa pemanggilannya.
7. **Referensi standar:**
   - **CWE-134:** Use of Externally-Controlled Format String
   - **SEI CERT C:** FIO30-C (Exclude user input from format strings)

---

## 4. Use-After-Free (UAF)

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Use-After-Free (UAF)** | `free(sesi); printf("%s", sesi->nama);` | `free(sesi); sesi = NULL;` lalu cek `if (sesi != NULL)` (atau gunakan `std::unique_ptr` di C++) | Hapus semua referensi (*dangling pointer*) segera setelah memori dibebaskan dan kelola siklus hidup objek secara jelas (RAII). | Jalankan skenario buat-hapus-pakai di bawah AddressSanitizer (`-fsanitize=address`); pastikan tidak ada laporan *heap-use-after-free*. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Use-After-Free (UAF).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Ketika sebuah blok memori telah dibebaskan (`free`/`delete`), alokator dapat memberikan alamat memori tersebut ke objek baru yang berbeda. Jika pointer lama (*dangling pointer*) masih dipakai untuk membaca atau menulis, data milik objek baru bisa bocor atau tertimpa—sering kali berujung pada kebocoran informasi, korupsi data, hingga pengambilalihan kontrol program.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```c
   #include <stdio.h>
   #include <stdlib.h>

   typedef struct { char nama[32]; int aktif; } Sesi;

   void proses_sesi(Sesi *sesi, int selesai) {
       if (selesai) {
           free(sesi);
       }
       // Tidak aman: pointer sesi masih diakses meski mungkin sudah dibebaskan
       if (sesi->aktif) {
           printf("Sesi: %s\n", sesi->nama);
       }
   }
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```c
   #include <stdio.h>
   #include <stdlib.h>

   typedef struct { char nama[32]; int aktif; } Sesi;

   void proses_sesi(Sesi **sesi_ptr, int selesai) {
       if (sesi_ptr == NULL || *sesi_ptr == NULL) {
           return;
       }
       if (selesai) {
           free(*sesi_ptr);
           *sesi_ptr = NULL; // Aman: langsung nolkan pointer setelah dibebaskan
           return;
       }
       if ((*sesi_ptr)->aktif) {
           printf("Sesi: %s\n", (*sesi_ptr)->nama);
       }
   }
   ```
   > [!TIP]
   > Di C++, gunakan *smart pointer* seperti `std::unique_ptr<Sesi>` agar pembersihan dan kepemilikan objek dikelola otomatis oleh RAII.
5. **Prinsip perbaikan dan praktik terbaik:**
   - Segera tetapkan pointer menjadi `NULL` setelah `free()` (atau `nullptr` setelah `delete`), dan pastikan semua salinan/alias pointer di struktur lain juga dihapus.
   - Tetapkan kepemilikan memori (*ownership*) yang tunggal dan jelas: satu komponen yang mengalokasikan, satu komponen yang membebaskan.
   - Di C++, hindari `new`/`delete` manual; gunakan `std::unique_ptr`, `std::shared_ptr`, dan `std::weak_ptr` (periksa dengan `.lock()` sebelum digunakan).
6. **Checklist verifikasi/regresi:**
   - [ ] Jalankan uji urutan aksi menu (buat -> hapus -> tampilkan/ubah) dengan AddressSanitizer (`-fsanitize=address`) atau Valgrind.
   - [ ] Pastikan seluruh pointer global/struktur yang menunjuk ke objek terhapus ikut di-reset ke `NULL`.
   - [ ] Verifikasi tidak ada akses terhadap objek yang sudah berstatus dihapus/ditutup.
7. **Referensi standar:**
   - **CWE-416:** Use After Free
   - **SEI CERT C:** MEM30-C (Do not access freed memory)

---

## 5. Double Free

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Double Free** | `free(buf)` di cabang galat lalu `free(buf)` lagi di akhir fungsi | Satu titik pembersihan (`goto cleanup`) + set `buf = NULL` setelah `free(buf)` | Pastikan setiap blok memori dibebaskan tepat satu kali; nolkan pointer sesudah `free()` karena `free(NULL)` aman dan tidak melakukan apa pun. | Uji seluruh jalur galat (*error path*) dan jalur normal di bawah AddressSanitizer/Valgrind; pastikan tidak ada peringatan *double-free*. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Double Free (Pembebasan Memori Ganda).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Memanggil `free()` dua kali pada alamat memori yang sama merusak struktur metadata internal alokator *heap* (*freelist*). Dampaknya berkisar dari *crash* seketika hingga kondisi di mana alokator menyerahkan blok memori yang sama kepada dua objek berbeda secara bersamaan (*overlapping chunks*).
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```c
   #include <stdlib.h>

   int muat_berkas(int gagal) {
       char *buf = (char *)malloc(256);
       if (!buf) return -1;

       if (gagal) {
           free(buf); // Pembebasan pertama
       }
       // Tidak aman: jalur eksekusi tetap lanjut dan membebaskan buf kedua kalinya
       free(buf);
       return gagal ? -1 : 0;
   }
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```c
   #include <stdlib.h>

   int muat_berkas(int gagal) {
       int status = 0;
       char *buf = (char *)malloc(256);
       if (!buf) return -1;

       if (gagal) {
           status = -1;
           goto cleanup;
       }

   cleanup:
       // Aman: satu titik pembebasan dan pointer langsung di-set NULL
       free(buf);
       buf = NULL;
       return status;
   }
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Terapkan pola pembersihan terpusat (*single exit / `goto cleanup`*) pada fungsi C yang memiliki banyak cabang galat.
   - Selalu set `ptr = NULL;` segera setelah `free(ptr);` (di standar C, `free(NULL)` dijamin aman sebagai *no-op*).
   - Di C++, gunakan objek RAII (`std::vector`, `std::unique_ptr`) sehingga destruktor otomatis membebaskan memori tepat satu kali.
6. **Checklist verifikasi/regresi:**
   - [ ] Uji semua cabang kondisi gagal (*error handling paths*), bukan hanya alur sukses.
   - [ ] Jalankan biner di bawah `-fsanitize=address` atau Valgrind dan pastikan nol laporan *double-free*.
   - [ ] Periksa fungsi penghapusan interaktif (misalnya "hapus item" dipanggil dua kali untuk indeks yang sama) agar menolak penghapusan kedua dengan aman.
7. **Referensi standar:**
   - **CWE-415:** Double Free
   - **SEI CERT C:** MEM31-C (Free dynamically allocated memory when no longer needed)

---

## 6. Heap Corruption

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Heap Corruption** | `char *p = malloc(n); memcpy(p, src, src_len);` tanpa cek `src_len <= n` | Cek batas `src_len <= cap`, alokasi `cap + 1`, periksa `NULL`, lalu salin sesuai batas | Selalu simpan kapasitas aktual setiap blok *heap* dan verifikasi panjang data sebelum setiap operasi baca/tulis (`memcpy`, indeks array). | Uji tulis/baca di batas atas kapasitas (termasuk kasus *off-by-one* dan `len == 0`) menggunakan AddressSanitizer. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Heap Corruption (Heap-based Buffer Overflow / Out-of-Bounds Heap Write).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** Menulis melewati ujung blok memori *heap* (bahkan hanya 1 byte / *off-by-one*) dapat merusak metadata *chunk* alokator atau data milik struktur *heap* yang bersebelahan. Dalam CTF Attack & Defense maupun layanan nyata, ini menjadi pintu utama kerusakan integritas memori, *crash* layanan, hingga pengubahan pointer fungsi atau data otorisasi di *heap*.
3. **Contoh potongan kode TIDAK AMAN (minimal):**
   ```c
   #include <stdlib.h>
   #include <string.h>

   char *salin_catatan(const char *src, size_t src_len, size_t kapasitas) {
       char *buf = (char *)malloc(kapasitas);
       // Tidak aman: tidak cek malloc NULL dan tidak cek apakah src_len > kapasitas
       memcpy(buf, src, src_len);
       buf[src_len] = '\0'; // Berpotensi off-by-one atau menulis jauh melewati batas heap
       return buf;
   }
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI:**
   ```c
   #include <stdint.h>
   #include <stdlib.h>
   #include <string.h>

   #define MAX_CATATAN 4096

   char *salin_catatan(const char *src, size_t src_len, size_t kapasitas) {
       if (src == NULL || kapasitas == 0 || kapasitas > MAX_CATATAN) {
           return NULL;
       }
       // Aman: pastikan panjang sumber muat dalam kapasitas (menyisakan 1 byte untuk '\0')
       if (src_len > kapasitas) {
           return NULL;
       }
       char *buf = (char *)malloc(kapasitas + 1);
       if (buf == NULL) {
           return NULL;
       }
       memcpy(buf, src, src_len);
       buf[src_len] = '\0';
       return buf;
   }
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Pasangkan setiap pointer *heap* dengan variabel `capacity` dan `length` dalam satu struct, lalu periksa batas pada setiap operasi baca/tulis.
   - Selalu perhitungkan ruang tambahan `+ 1` byte untuk *null terminator* string C (`\0`) agar terhindar dari kesalahan *off-by-one*.
   - Periksa hasil `malloc`/`calloc`/`realloc` terhadap `NULL`; saat memakai `realloc`, simpan ke pointer sementara terlebih dahulu agar tidak terjadi kebocoran memori jika gagal.
   - Hindari aritmetika pointer manual bila akses indeks berbatas sudah cukup jelas.
6. **Checklist verifikasi/regresi:**
   - [ ] Uji kasus batas tepat di ukuran buffer (`src_len == kapasitas`), lebih 1 byte (`kapasitas + 1`), dan ukuran `0` dengan `-fsanitize=address`.
   - [ ] Verifikasi tidak ada laporan *heap-buffer-overflow* pada saat penulisan maupun pembacaan.
   - [ ] Pastikan seluruh pemanggilan `realloc` memakai pointer sementara.
7. **Referensi standar:**
   - **CWE-122:** Heap-based Buffer Overflow
   - **CWE-787:** Out-of-bounds Write
   - **SEI CERT C:** MEM35-C (Allocate sufficient memory for an object)

---

## 7. Stack Canary

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Ketiadaan Stack Canary** | `gcc -fno-stack-protector app.c -o app` | `gcc -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 app.c -o app` | Aktifkan *Stack Smashing Protection* (SSP) saat kompilasi untuk mendeteksi penimpaan *stack* sebelum fungsi kembali, di samping memperbaiki bug overflow di kode. | Periksa biner dengan `checksec` atau `readelf -s` dan pastikan simbol `__stack_chk_fail` ada. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Ketiadaan Proteksi Stack Canary (*Disabled Stack Smashing Protection*).
2. **Mengapa berbahaya dari sudut pandang pertahanan:** *Stack Canary* adalah nilai rahasia acak yang ditempatkan compiler di antara buffer lokal dan *return address* pada *stack*. Jika proteksi ini dimatikan (`-fno-stack-protector`), setiap celah *stack buffer overflow* yang lolos audit dapat langsung menimpa alamat kembali fungsi tanpa terdeteksi, sehingga risiko pengambilalihan kendali eksekusi meningkat drastis.
3. **Contoh konfigurasi/kode TIDAK AMAN (minimal):**
   ```makefile
   # Tidak aman: secara eksplisit menonaktifkan perlindungan stack canary
   CFLAGS = -O0 -fno-stack-protector
   app: app.c
   	gcc $(CFLAGS) app.c -o app
   ```
4. **Contoh versi konfigurasi/kode SUDAH DIPERBAIKI:**
   ```makefile
   # Aman: mengaktifkan stack protector kuat dan pemeriksaan buffer pustaka
   CFLAGS = -O2 -Wall -Wextra -fstack-protector-strong -D_FORTIFY_SOURCE=2
   app: app.c
   	gcc $(CFLAGS) app.c -o app
   ```
5. **Prinsip perbaikan dan praktik terbaik:**
   - Gunakan `-fstack-protector-strong` sebagai standar minimal pada seluruh biner C/C++ (atau `-fstack-protector-all` untuk layanan jaringan yang sangat kritis).
   - **Penting:** Stack Canary adalah *pertahanan berlapis (defense-in-depth)* untuk menghentikan program secara aman (`__stack_chk_fail`) ketika korupsi *stack* terjadi—**bukan** pengganti perbaikan *buffer overflow* atau *format string* (karena kebocoran memori dapat mengurangi efektivitas canary).
   - Pastikan tidak ada skrip *build* atau *Makefile* bawaan soal/proyek yang menyelipkan `-fno-stack-protector`.
6. **Checklist verifikasi/regresi:**
   - [ ] Periksa `Makefile` / `CMakeLists.txt` agar tidak memuat `-fno-stack-protector`.
   - [ ] Jalankan `checksec --file=./app` dan pastikan status **Canary: Canary found**.
   - [ ] Alternatif tanpa `checksec`: jalankan `readelf -s ./app | grep __stack_chk_fail` dan pastikan simbol terdeteksi.
7. **Referensi standar:**
   - **CWE-121:** Stack-based Buffer Overflow
   - **CWE-693:** Protection Mechanism Failure
   - **OpenSSF:** Compiler Options Hardening Guide for C and C++

---

## 8. ASLR / NX / PIE (Hardening Biner)

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Hardening Biner Lemah (No PIE / Exec Stack / No RELRO / No ASLR)** | `gcc -no-pie -z execstack -z norelro app.c -o app` | `gcc -O2 -fPIE -pie -Wl,-z,noexecstack -Wl,-z,relro,-z,now app.c -o app` + ASLR OS aktif (`=2`) | Aktifkan NX (memori data tidak dapat dieksekusi), PIE + ASLR (pengacakan tata letak memori), dan Full RELRO (melindungi tabel simbol GOT). | Periksa biner dengan `checksec` (NX, PIE, Full RELRO aktif) serta pastikan `/proc/sys/kernel/randomize_va_space` bernilai `2`. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Ketiadaan Mitigasi Hardening Memori & Biner (Non-PIE, Executable Stack / No NX, Partial/No RELRO, ASLR Nonaktif).
2. **Mengapa berbahaya dari sudut pandang pertahanan:**
   - **Tanpa NX (*Executable Stack/Heap*):** Area data seperti *stack* bisa ditandai dapat dieksekusi, sehingga data yang ditulis ke buffer dapat dijalankan sebagai instruksi mesin.
   - **Tanpa PIE & ASLR:** Alamat dasar biner, pustaka, *stack*, dan *heap* selalu tetap sama di setiap eksekusi (*predictable addresses*), memudahkan pemanfaatan bug korupsi memori.
   - **Tanpa Full RELRO:** Tabel *Global Offset Table* (GOT) tetap dapat ditulis saat runtime, sehingga pointer fungsi pustaka berisiko diubah jika terjadi *arbitrary write*.
3. **Contoh konfigurasi/kode TIDAK AMAN (minimal):**
   ```makefile
   # Tidak aman: menonaktifkan PIE, membuat stack executable, dan mematikan RELRO
   app: app.c
   	gcc -no-pie -z execstack -Wl,-z,norelro app.c -o app
   ```
4. **Contoh versi konfigurasi/kode SUDAH DIPERBAIKI:**
   ```makefile
   # Aman: mengaktifkan PIE, NX (noexecstack), Full RELRO, SSP, dan Fortify
   CFLAGS  = -O2 -Wall -Wextra -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat -Werror=format-security
   LDFLAGS = -pie -Wl,-z,noexecstack -Wl,-z,relro,-z,now

   app: app.c
   	gcc $(CFLAGS) app.c $(LDFLAGS) -o app
   ```
   *(Di sisi sistem operasi Linux, pastikan ASLR penuh aktif melalui `sysctl kernel.randomize_va_space=2`.)*
5. **Prinsip perbaikan dan praktik terbaik:**
   - Selalu kompilasi layanan jaringan dengan **PIE** (`-fPIE -pie`), **NX** (`-Wl,-z,noexecstack`), dan **Full RELRO** (`-Wl,-z,relro,-z,now`).
   - Pastikan sistem operasi/kontainer menjalankan ASLR penuh (`randomize_va_space = 2`) dan jangan mematikannya di skrip startup.
   - Jangan gunakan fungsi seperti `mprotect` atau `mmap` dengan kombinasi izin tulis sekaligus eksekusi (`PROT_WRITE | PROT_EXEC` / prinsip **W^X**).
   - Gabungkan hardening kompilasi dengan *sandboxing* (pengguna *non-root*, `seccomp`, hak berkas minimal).
6. **Checklist verifikasi/regresi:**
   - [ ] Jalankan `checksec --file=./app` dan pastikan: **NX enabled**, **PIE enabled**, **Full RELRO**, dan **Canary found**.
   - [ ] Jalankan `readelf -l ./app | grep GNU_STACK` dan pastikan flag adalah `RW` (bukan `RWE`).
   - [ ] Periksa `cat /proc/sys/kernel/randomize_va_space` bernilai `2` pada lingkungan host/server.
   - [ ] Audit kode agar tidak ada pemanggilan `mmap`/`mprotect` dengan `PROT_WRITE | PROT_EXEC`.
7. **Referensi standar:**
   - **CWE-119:** Improper Restriction of Operations within the Bounds of a Memory Buffer
   - **CWE-693:** Protection Mechanism Failure
   - **OpenSSF:** Compiler Options Hardening Guide for C and C++

---

## 9. Safe Memory Handling

### Tabel Ringkas
| Nama Kerentanan | Contoh Kode Tidak Aman Minimal | Contoh Perbaikan | Prinsip Mitigasi | Checklist Verifikasi |
| :--- | :--- | :--- | :--- | :--- |
| **Unsafe Memory Handling** | Struct tak diinisialisasi, raw `new`/`delete`, rahasia tersisa di buffer | Inisialisasi nol (`{0}`/`calloc`), gunakan RAII (`std::vector`/`std::unique_ptr`), bersihkan rahasia dengan `explicit_bzero` | Inisialisasi seluruh memori sebelum dibaca, kelola siklus hidup memori dengan RAII/kontainer aman, dan hapus data sensitif sebelum membebaskan memori. | Kompilasi dengan `-Wall -Wextra -Wuninitialized` serta uji di bawah ASan + LeakSanitizer (LSan) untuk memastikan nol kebocoran dan nol baca tak terinisialisasi. |

### Dokumentasi Lengkap
1. **Nama kerentanan/kelemahan:** Penanganan Memori Tidak Aman (Uninitialized Memory, Memory Leak, Raw Pointer Misuse, & Sisa Data Sensitif di Memori).
2. **Mengapa berbahaya dari sudut pandang pertahanan:**
   - **Memori belum diinisialisasi (*uninitialized memory*):** Dapat berisi sisa alamat memori (membocorkan tata letak ASLR) atau sisa token/kunci rahasia dari operasi sebelumnya.
   - **Kebocoran memori (*memory leak*):** Pada layanan CTF Attack & Defense yang berjalan terus-menerus, kebocoran memori perlahan menghabiskan RAM hingga layanan mati (*Availability/SLA loss*).
   - **Sisa rahasia di memori:** Kunci atau kata sandi yang tidak dihapus sebelum `free()` dapat terbaca kembali saat blok memori digunakan ulang.
3. **Contoh potongan kode TIDAK AMAN (minimal – C++):**
   ```cpp
   #include <cstring>

   void proses_token(const char *input, size_t len) {
       // Tidak aman: raw new[] rawan bocor jika keluar lebih awal, tidak diinisialisasi,
       // dan data rahasia tidak dibersihkan sebelum dihapus
       char *buf = new char[64];
       if (len >= 64) {
           return; // Memory leak!
       }
       std::memcpy(buf, input, len);
       // ... proses token ...
       delete[] buf;
   }
   ```
4. **Contoh versi kode SUDAH DIPERBAIKI (C++ modern & praktik aman):**
   ```cpp
   #include <algorithm>
   #include <cstring>
   #include <string>
   #include <vector>

   void proses_token(const std::string &input) {
       if (input.size() >= 64) {
           return;
       }
       // Aman: RAII std::vector terinisialisasi nol dan otomatis dibebaskan di semua jalur
       std::vector<char> buf(64, '\0');
       std::copy(input.begin(), input.end(), buf.begin());

       // ... proses token ...

       // Aman: bersihkan data sensitif sebelum memori dilepas (explicit_bzero di Linux/BSD)
       explicit_bzero(buf.data(), buf.size());
   }
   ```
   *(Di bahasa C murni: selalu inisialisasi struct dengan `struct Data d = {0};` atau `calloc()`, gunakan pola `goto cleanup`, dan panggil `explicit_bzero(buf, size)` sebelum `free(buf)`.)*
5. **Prinsip perbaikan dan praktik terbaik:**
   - **Inisialisasi selalu:** Inisialisasi setiap variabel dan struct (`= {0}` di C, `{}` di C++) sebelum dipakai atau dikirim melalui jaringan/berkas (perhatikan juga *padding bytes* pada struct dengan `memset`).
   - **Gunakan RAII di C++:** Prioritaskan `std::string`, `std::vector`, `std::array`, `std::span`, dan `std::unique_ptr`; gunakan `.at()` untuk akses indeks dengan pemeriksaan batas otomatis.
   - **Hapus data sensitif dengan aman:** Gunakan `explicit_bzero()` (POSIX/Linux) atau `memset_s()` agar pembersihan buffer kata sandi/kunci tidak dihilangkan oleh optimasi compiler (*dead store elimination*).
   - **Periksa semua kode kembali (*return value*):** Selalu cek kegagalan `malloc`, `read`, `write`, `snprintf`, dan `fopen`.
6. **Checklist verifikasi/regresi:**
   - [ ] Kompilasi dengan `-Wall -Wextra -Wuninitialized` dan pastikan nol peringatan terkait variabel tak terinisialisasi.
   - [ ] Jalankan uji beban berulang dengan LeakSanitizer (`-fsanitize=address,leak`) atau Valgrind (`--leak-check=full --track-origins=yes`).
   - [ ] Pastikan struktur yang disalin ke soket/berkas sudah dinolkan sepenuhnya termasuk *padding bytes*-nya.
   - [ ] Pastikan buffer berisi kunci/kata sandi dibersihkan dengan `explicit_bzero()` sebelum keluar dari cakupan (*scope*).
7. **Referensi standar:**
   - **CWE-457:** Use of Uninitialized Variable
   - **CWE-401:** Missing Release of Memory after Effective Lifetime
   - **CWE-226:** Sensitive Information in Resource Not Removed Before Reuse
   - **SEI CERT C / C++:** EXP33-C, MEM51-CPP

---

## Ringkasan Checklist Kompilasi & Verifikasi Biner

Gunakan daftar singkat ini setiap kali melakukan *patching* dan kompilasi ulang layanan C/C++ pada pelatihan CTF Attack & Defense:

| Tahap | Perintah / Flag Rekomendasi | Tujuan Pertahanan |
| :--- | :--- | :--- |
| **Build Produksi (Hardened)** | `gcc -O2 -Wall -Wextra -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat -Werror=format-security -Wl,-z,noexecstack -Wl,-z,relro,-z,now app.c -o app` | Mengaktifkan Canary, PIE, NX, Full RELRO, Fortify Source, dan menolak bug Format String saat kompilasi. |
| **Build Pengujian (Sanitizer)** | `gcc -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer app.c -o app_asan` | Mendeteksi *buffer overflow*, *UAF*, *double free*, *heap overflow*, kebocoran memori, dan *integer overflow* saat uji regresi. |
| **Verifikasi Mitigasi Biner** | `checksec --file=./app` (atau `readelf -l ./app` & `readelf -s ./app`) | Memastikan seluruh proteksi (Canary, NX, PIE, Full RELRO) benar-benar terpasang pada biner hasil *build*. |
| **Verifikasi ASLR Sistem** | `cat /proc/sys/kernel/randomize_va_space` (harus bernilai `2`) | Memastikan pengacakan ruang alamat penuh aktif di tingkat kernel Linux. |
