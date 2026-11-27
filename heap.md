A. Ringkasan Tipe Vulnerability & Pattern Exploit

Eksploitasi heap modern berpusat pada manipulasi metadata malloc/free untuk mengubah bug memori menjadi primitif arbitrary read/write. Pendekatan yang dipakai sangat bergantung pada versi glibc dan jenis bug yang tersedia.

1. Heap Overflow

Bug di mana penulisan data melebihi batas chunk yang dialokasikan. Dampaknya bisa merusak header chunk berikutnya, memungkinkan overlapping chunks atau metadata corruption.

· Pattern umum: Overflow dari chunk A ke header chunk B → memalsukan size chunk B → memaksa free() melakukan konsolidasi yang salah → mendapatkan chunk yang tumpang tindih dengan area lain.
· Contoh Writeup: CYBERGON CTF 2023 - notebook, di mana overflow pada fungsi edit memungkinkan penimpaan pointer chunk sehingga didapatkan arbitrary read/write.

2. Use-After-Free (UAF)

Pointer ke memori yang sudah di-free masih digunakan. Ini adalah "bahan bakar" utama untuk tcache poisoning.

· Pattern umum: free(a) → pointer a masih bisa diakses (dangling) → edit(a, target) untuk menimpa fd → malloc() berikutnya mengembalikan alamat target.
· Contoh Writeup: picoCTF 2024 - heap 3 memanfaatkan UAF untuk primitif write-what-where.

3. Double Free

Membebaskan chunk yang sama dua kali. Ini adalah jalan pintas untuk mendapatkan duplikasi chunk di freelist.

· Pattern umum: free(a); free(a); → alokasi berikutnya mengembalikan pointer yang sama dua kali → memungkinkan tcache dup atau fastbin dup.
· Contoh Writeup: zer0pts CTF 2020 - diylist, memanfaatkan double free pada list_del untuk tcache poisoning.

4. Off-by-One / Off-by-Null

Kesalahan penulisan 1 byte (seringkali null byte \x00) yang meluber ke header chunk berikutnya. Ini bisa memicu backward consolidation yang tidak sah (House of Einherjar) atau menciptakan overlapping chunks.

· Pattern umum: Null byte menghapus flag PREV_INUSE chunk berikutnya → saat free(), glibc mengira chunk sebelumnya juga free → konsolidasi mundur ke chunk palsu yang dikendalikan penyerang.
· Contoh Writeup: Cyber Apocalypse CTF 2022 - Bon-nie-appetit menggunakan off-by-one untuk mengubah ukuran chunk dan mendapatkan libc leak.

---

B. Teknik Eksploitasi Spesifik (House of X & Lainnya)

Teknik Deskripsi Singkat Pattern Kunci Referensi Writeup / Sumber
tcache Poisoning Menimpa fd pada chunk yang sudah di-free untuk mengarahkan alokasi berikutnya ke alamat arbitrer. Ini adalah "pekerja utama" eksploitasi heap modern. free(a) → edit(a, target) → malloc() mengembalikan target. Di glibc 2.32+, fd di-XOR dengan (chunk_addr >> 12) (safe-linking), jadi butuh heap leak dulu. how2heap; writeup tcache poisoning di glibc 2.31 & 2.35
fastbin dup Double-free ke dalam fastbin (bukan tcache). Berguna saat tcache penuh atau tidak tersedia untuk ukuran chunk target. free(a); free(b); free(a); → malloc() mengembalikan a lagi. Memerlukan fake chunk dengan size yang valid di alamat target. how2heap (glibc_2.23/fastbin_dup.c)
Unsorted Bin Attack Menulis nilai besar (alamat main_arena) ke lokasi arbitrer dengan mengkorupsi bk pointer chunk di unsorted bin. Korupsi bk chunk unsorted → malloc() memindahkan chunk → bk->fd = chunk menulis pointer heap/libc ke target. how2heap; sering digabung dengan teknik lain untuk leak
House of Force Menimpa ukuran top chunk menjadi 0xffffffffffffffff, lalu meminta alokasi besar agar malloc mengembalikan pointer ke alamat target. Mati di glibc ≥ 2.29 karena ada pengecekan konsistensi top size. top_chunk->size = -1 → malloc(target - top - 2*SIZE_SZ) → pointer kembali ke target. how2heap (glibc_2.23/house_of_force.c)
House of Spirit Membebaskan fake chunk yang terletak di area yang dikendalikan penyerang (stack, .bss, heap) sehingga malloc berikutnya mengembalikan pointer ke sana. Tulis pointer ke fake chunk → free(fake_ptr) → malloc() mengembalikan fake chunk → tulis ke target. how2heap; PWN学习之house of系列
House of Einherjar Memanfaatkan off-by-one null byte untuk memalsukan prev_size dan memicu backward consolidation ke chunk palsu. Null byte di header chunk B → free(B) → konsolidasi mundur ke fake chunk di area yang dikontrol. how2heap; HackTricks
House of Orange Mendapatkan unsorted bin dan mengeksekusi kode tanpa memanggil free(). Biasanya dengan mengkorupsi top chunk untuk memicu sysmalloc, lalu menimpa _IO_list_all untuk FSOP. Korupsi top chunk → malloc besar memicu sysmalloc → top chunk lama masuk unsorted bin → unsorted bin attack ke _IO_list_all → fake FILE → exit() → shell. how2heap; CTF Wiki
House of Apple 2 (FSOP) Teknik modern (glibc 2.34+) setelah __free_hook/__malloc_hook dihapus. Menggunakan File Stream Oriented Programming melalui _IO_wfile_jumps. UAF → leak libc & heap → tcache poisoning ke _IO_list_all → fake FILE dengan vtable _IO_wfile_jumps → exit() memicu system(fp). how2heap; 0xFun 2026 writeup

---

C. Referensi Writeup & Repositori Utama

1. shellphish/how2heap (GitHub): Wajib clone. Ini adalah "kitab suci" eksploitasi heap. Setiap teknik punya file .c yang bisa dikompilasi dan dijalankan, dan direktori dipisah berdasarkan versi glibc (dari 2.23 hingga 2.43). Ini adalah cara paling akurat untuk memverifikasi apakah suatu teknik masih "hidup" di versi target-mu.
2. AeonDave/malskill — heap.md: Referensi komprehensif yang mencakup fundamental, tcache/fastbin, House of X, hingga pola eksploitasi lanjutan seperti Heap Grooming dan Unsafe Unlink ke BSS.
3. ljagiello/ctf-skills — heap-techniques.md & field-notes.md: Catatan lapangan yang sangat praktis. Membahas heap feng shui, teknik spesifik per versi glibc, dan House of Apple 2 untuk glibc 2.34+.
4. CTFtime Writeup: Selalu cek arsip CTFtime untuk writeup challenge spesifik. Contohnya 0CTF/TCTF 2022 babyheap (glibc 2.35, FSOP) dan HITCON 2016 House of Orange (teknik legendaris).
5. Encod3d-Sec/TORCH — heap-exploitation.md: Penjelasan konseptual yang sangat baik tentang model internal heap, primitif berdasarkan kelas bug, dan pemetaan teknik per versi glibc.

---

D. Tips yang Efektif

· Selalu Cek Versi glibc: Teknik seperti House of Force sudah mati di glibc modern. Verifikasi dengan strings libc.so.6 | grep GLIBC sebelum menerapkan suatu teknik.
· Fokus pada "Primitif": Alih-alih menghafal nama teknik, pahami primitif yang dihasilkan (misalnya arbitrary write). Ini akan membantumu memilih teknik yang tepat saat menghadapi tantangan nyata.
· Praktikkan Langsung: Clone how2heap, kompilasi file .c yang relevan, jalankan dengan pwndbg atau gef, dan modifikasi eksploitasinya. Ini adalah cara terbaik untuk membangun intuisi.
