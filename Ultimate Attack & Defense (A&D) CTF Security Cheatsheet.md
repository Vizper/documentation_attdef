**ULTIMATE ATTACK & DEFENSE (A&D) CTF CODE REVIEW & PATCHING CHEATSHEET**

*Edisi Lengkap (28 Kategori Kerentanan): Web, API, Cryptography, Binary/Memory Safety, GraphQL, WebSocket, & Fast-Patching Guide untuk Kompetisi A&D CTF*

| STRATEGI KILAT A&D CTF (5 MENIT PERTAMA): 1. Grep Sinks Berbahaya: Cari langsung eval(, exec(, pickle, yaml.load, subprocess, shell=True, system(, unserialize, innerHTML, render_template_string, executescript, strcpy, gets. 2. Cek Hardcoded Secrets & Backdoor: Cari string token/password statis, route tersembunyi (/debug, /admin_backdoor), atau parameter debug=True. 3. Patch Tanpa Merusak SLA (Service Level Agreement): Pastikan fungsionalitas normal (checker bot) tetap berjalan 100%! Jangan memblokir seluruh endpoint; sanitasi hanya input berbahaya. |
| :--- |

| No | Kerentanan | Bahasa / Stack | Sink / Pola Berbahaya | Quick Patch (Anti-SLA Break) |
| :--- | :--- | :--- | :--- | :--- |
| 1 | SQL Injection (SQLi) | Python, PHP, JS, Java | f"SELECT...{x}", executescript() | Parameterized query (?, %s, $1) |
| 2 | NoSQL Injection | Node.js / MongoDB | findOne({ user: req.body.user }) | Cek typeof x === 'string' |
| 3 | OS Command Injection | Python, PHP, Node.js | shell=True, system(), exec() | shell=False + list argumen + regex |
| 4 | SSTI (Template Injection) | Python, PHP, Node.js | render_template_string(f"...{x}") | Template statis + variabel konteks |
| 5 | XSS (Reflected/Stored/DOM) | HTML/JS, PHP, Python | innerHTML, \|safe, {!! $x !!} | textContent / auto-escape / DOMPurify |
| 6 | Path Traversal / LFI / RFI | Python, PHP, Node.js | open(dir + x), include($_GET['p']) | os.path.realpath() prefix check |
| 7 | Insecure File Upload | PHP, Python, Node.js | Simpan nama asli di folder publik | Whitelist ext + UUID rename + luar webroot |
| 8 | Insecure Deserialization | Python, PHP, Java | pickle.loads, yaml.load, unserialize | yaml.safe_load, JSON + HMAC |
| 9 | SSRF | Semua Bahasa | requests.get(url) tanpa filter IP | Whitelist host + blokir private/loopback |
| 10 | IDOR / BOLA | Web / REST API | Ambil data by ID tanpa cek session | Cek owner_id == current_user.id |
| 11 | BFLA / Privilege Escalation | Web / REST API | Route admin tanpa cek role / Mass Assignment | Decorator @admin_required + whitelist field |
| 12 | JWT Misconfiguration | Node.js, Python, PHP | alg='none', unverified header, weak key | Hardcode algorithms=['HS256'] + env key |
| 13 | Race Condition (TOCTOU) | Python, Go, Node.js | Cek saldo -> delay -> update non-atomik | Mutex Lock / Atomic SQL UPDATE |
| 14 | XXE (XML External Entity) | Java, PHP, Python | XMLParser(resolve_entities=True) | defusedxml / disallow-doctype-decl |
| 15 | Prototype Pollution | JavaScript (Node.js) | Recursive merge tanpa filter __proto__ | Blokir __proto__, constructor, prototype |
| 16 | CSRF & Open Redirect | Web App | POST tanpa CSRF token; redirect(next) | CSRF token + SameSite; cek netloc == '' |
| 17 | Weak Crypto & Randomness | Semua Bahasa | MD5/SHA1, random.randint(), ECB mode | bcrypt/Argon2, secrets module, AES-GCM |
| 18 | Mass Assignment | Python, JS, PHP, Ruby | User(**request.json) / Object.assign | Filter field yang diizinkan (whitelist) |
| 19 | ReDoS (Regex DoS) | JS, Python, Java | Regex nested quantifier (a+)+ pada input | Batasi panjang input / regex linear |
| 20 | GraphQL Introspection/Batching | Node.js, Python | Introspection aktif, tanpa query depth limit | Disable introspection + depth limit |
| 21 | WebSocket Hijacking (CSWSH) | Node.js, Python | Tidak validasi header Origin saat handshake | Validasi Origin whitelist + token auth |
| 22 | HTTP Request Smuggling / CRLF | Proxy / Python / PHP | Input user masuk ke HTTP response header | Hapus karakter \r dan \n dari header |
| 23 | CORS Misconfiguration | Semua Web API | Access-Control-Allow-Origin: * + Credentials | Whitelist origin eksplisit |
| 24 | Type Juggling / Loose Compare | PHP, JavaScript | == di PHP ('0e123' == '0e456'), == di JS | Gunakan strict comparison (===) & hash_equals |
| 25 | Buffer Overflow & Format String | C / C++ (Pwn / A&D) | gets(), strcpy(), sprintf(), printf(buf) | fgets(), strncpy(), printf("%s", buf) |
| 26 | Integer Overflow / Underflow | C / C++ / Solidity | malloc(len * sizeof(int)) tanpa cek batas | Cek overflow sebelum alokasi/aritmatika |
| 27 | Use-After-Free & Double Free | C / C++ | free(ptr) tanpa ptr = NULL | Set ptr = NULL segera setelah free() |
| 28 | Zip Slip (Archive Traversal) | Python, Java, Go | tar.extractall() / zipfile tanpa cek path | Validasi target path tiap member arsip |

## 1. SQL Injection (SQLi) & Second-Order SQLi

**Dampak A&D: **Authentication bypass, pencurian seluruh flag di database, modifikasi data, hingga RCE.

**Pola Deteksi: **Konkatenasi string / f-string pada query SQL, penggunaan executescript() di SQLite, atau ORDER BY / nama kolom dinamis.

| # [VULNERABLE - Python] cursor.execute(f"SELECT * FROM users WHERE username = '{username}'") // [VULNERABLE - PHP] $res = mysqli_query($conn, "SELECT * FROM items WHERE id = " . $_GET['id']); # [PATCHED - Python] Parameterized Query (Untuk kolom dinamis, gunakan whitelist!) cursor.execute("SELECT * FROM users WHERE username = ?", (username,)) // [PATCHED - PHP PDO] $stmt = $pdo->prepare("SELECT * FROM items WHERE id = :id"); $stmt->execute(['id' => $_GET['id']]); |
| :--- |

## 2. NoSQL Injection

**Dampak A&D: **Login bypass menggunakan operator MongoDB seperti {"$ne": null} atau ekstraksi flag via $regex.

**Pola Deteksi: **Meneruskan req.body atau req.query langsung ke query database NoSQL tanpa memastikan tipe datanya primitif (string/number).

| // [VULNERABLE - Node.js / Express + MongoDB] const user = await db.collection('users').findOne({ username: req.body.username, password: req.body.password }); // [PATCHED - Node.js] Pastikan input adalah string murni if (typeof req.body.username !== 'string' \|\| typeof req.body.password !== 'string') { return res.status(400).json({ error: 'Invalid input' }); } const user = await db.collection('users').findOne({ username: req.body.username, password: req.body.password }); |
| :--- |

## 3. OS Command Injection

**Dampak A&D: **Remote Code Execution (RCE) langsung membaca file /flag di server.

**Pola Deteksi: **Pemanggilan subprocess(..., shell=True), os.system(), os.popen() di Python; system(), exec(), shell_exec(), backticks (`) di PHP; child_process.exec() di Node.js.

| # [VULNERABLE - Python & PHP] subprocess.check_output(f"ping -c 1 {host}", shell=True) // PHP: system("ping -c 1 " . $_GET['host']); # [PATCHED - Python & PHP] Hindari shell=True, gunakan list argumen & regex ketat if not re.match(r'^[a-zA-Z0-9.-]+$', host): abort(400) subprocess.run(["ping", "-c", "1", host], shell=False, timeout=3) // PHP: system("ping -c 1 " . escapeshellarg($_GET['host'])); |
| :--- |

## 4. Server-Side Template Injection (SSTI)

**Dampak A&D: **RCE melalui eksploitasi objek internal engine (Jinja2, Twig, EJS, Freemarker).

**Pola Deteksi: **Menggabungkan input pengguna ke dalam string template sebelum dirender oleh template engine.

| # [VULNERABLE - Python Flask] return render_template_string(f"<h3>Hello {request.args.get('name')}</h3>") # [PATCHED - Python Flask] Passing variabel melalui parameter konteks return render_template_string("<h3>Hello {{ name }}</h3>", name=request.args.get('name')) |
| :--- |

## 5. Cross-Site Scripting (XSS - Reflected, Stored, DOM)

**Dampak A&D: **Mencuri cookie/localStorage admin bot pada tantangan A&D atau Web CTF.

**Pola Deteksi: **Penggunaan |safe, Markup(), {!! $var !!}, dangerouslySetInnerHTML, innerHTML, atau document.write().

| // [VULNERABLE - JavaScript DOM] document.getElementById('msg').innerHTML = location.hash.slice(1); // [PATCHED - JavaScript DOM] Gunakan textContent untuk teks biasa document.getElementById('msg').textContent = decodeURIComponent(location.hash.slice(1)); |
| :--- |

## 6. Path Traversal / Local File Inclusion (LFI) / RFI

**Dampak A&D: **Membaca file /flag atau source code aplikasi, serta RCE via PHP wrapper / log poisoning.

**Pola Deteksi: **open(), send_file(), include(), require(), fs.readFile() dengan path yang mengandung input pengguna.

| # [VULNERABLE - Python] return send_file(os.path.join('/app/public', request.args.get('file'))) # [PATCHED - Python] Cek realpath berada di dalam direktori dasar base = os.path.realpath('/app/public') target = os.path.realpath(os.path.join(base, request.args.get('file', ''))) if not target.startswith(base + os.sep): abort(403) return send_file(target) |
| :--- |

## 7. Insecure File Upload

**Dampak A&D: **Upload web shell (.php, .py, .jsp) untuk RCE penuh.

**Pola Deteksi: **Validasi hanya berdasarkan Content-Type header atau menyimpan file dengan ekstensi asli ke folder publik.

| // [VULNERABLE - PHP] move_uploaded_file($_FILES['file']['tmp_name'], 'uploads/' . $_FILES['file']['name']); // [PATCHED - PHP] Whitelist ekstensi + nama acak + matikan eksekusi PHP di folder uploads $ext = strtolower(pathinfo($_FILES['file']['name'], PATHINFO_EXTENSION)); if (!in_array($ext, ['png', 'jpg', 'txt'])) die('Invalid'); move_uploaded_file($_FILES['file']['tmp_name'], 'uploads/' . bin2hex(random_bytes(16)) . '.' . $ext); |
| :--- |

## 8. Insecure Deserialization

**Dampak A&D: **RCE instan saat payload diterima (sering digunakan bot attacker di A&D CTF).

**Pola Deteksi: **pickle.loads(), marshal.loads(), yaml.load() (Python); unserialize() (PHP); ObjectInputStream (Java); node-serialize (JS).

| # [VULNERABLE - Python] obj = pickle.loads(base64.b64decode(cookie)) cfg = yaml.load(raw_yaml, Loader=yaml.Loader) # [PATCHED - Python] Ganti dengan JSON atau yaml.safe_load obj = json.loads(base64.b64decode(cookie)) # Wajib disertai verifikasi HMAC! cfg = yaml.safe_load(raw_yaml) |
| :--- |

## 9. Server-Side Request Forgery (SSRF)

**Dampak A&D: **Akses layanan internal di localhost (misal internal admin panel di port 8080/5000) untuk mengambil flag.

**Pola Deteksi: **requests.get(), urllib.request.urlopen(), curl_exec(), axios.get() dengan URL dari user.

| # [VULNERABLE - Python] return requests.get(request.args.get('url')).text # [PATCHED - Python] Validasi skema, resolve IP, dan blokir IP internal/loopback parsed = urlparse(url) ip = ipaddress.ip_address(socket.gethostbyname(parsed.hostname)) if parsed.scheme not in ('http', 'https') or ip.is_private or ip.is_loopback or ip.is_link_local: abort(403) return requests.get(url, allow_redirects=False, timeout=3).text |
| :--- |

## 10. IDOR / Broken Object Level Authorization (BOLA)

**Dampak A&D: **Mengakses catatan, pesan, atau profil user lain (termasuk flag yang disimpan oleh checker bot).

**Pola Deteksi: **Endpoint mengambil parameter ID (note_id, user_id, ticket_id) tanpa mengecek apakah user yang login berhak.

| # [VULNERABLE - Python] note = db.query("SELECT * FROM notes WHERE id = ?", (note_id,)) return jsonify(note) # [PATCHED - Python] Sertakan user_id sesi di klausa WHERE note = db.query("SELECT * FROM notes WHERE id = ? AND owner_id = ?", (note_id, session['user_id'])) if not note: abort(403) |
| :--- |

## 11. Broken Function Level Authorization (BFLA) & Mass Assignment

**Dampak A&D: **User biasa mengakses fitur admin atau menimpa field role='admin' saat registrasi/update profil.

**Pola Deteksi: **Route admin tanpa decorator otorisasi, atau mengikat JSON request langsung ke model database (User(**data)).

| # [VULNERABLE - Mass Assignment] user = User(**request.get_json()) # Penyerang kirim {"username":"x", "is_admin":true} # [PATCHED - Whitelist field yang diizinkan] data = request.get_json() user = User(username=data['username'], password=hash_pw(data['password']), is_admin=False) |
| :--- |

## 12. JWT Misconfiguration & Algorithm Bypass

**Dampak A&D: **Memalsukan token admin tanpa mengetahui secret key.

**Pola Deteksi: **algorithms=['HS256', 'none'], mengambil alg dari header tanpa verifikasi, atau secret key hardcoded lemah.

| # [VULNERABLE - Python] alg = jwt.get_unverified_header(token)['alg'] payload = jwt.decode(token, SECRET, algorithms=[alg, 'none']) # [PATCHED - Python] Hardcode algoritma di server & gunakan secret kuat payload = jwt.decode(token, os.environ['JWT_SECRET'], algorithms=['HS256']) |
| :--- |

## 13. Race Condition (TOCTOU)

**Dampak A&D: **Double spending saldo, bypass limitasi klaim hadiah/kupon.

**Pola Deteksi: **Cek kondisi -> operasi I/O -> update data tanpa locking atau transaksi database atomik.

| # [VULNERABLE - Python] if user.balance >= price: user.balance -= price; db.commit() # [PATCHED - Atomic SQL Update] cur.execute("UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?", (price, uid, price)) if cur.rowcount == 0: abort(400) |
| :--- |

## 14. XML External Entity (XXE)

**Dampak A&D: **Membaca file lokal (/flag) melalui definisi entitas eksternal <!ENTITY xxe SYSTEM "file:///flag">.

**Pola Deteksi: **Parsing XML menggunakan lxml, xml.etree, DOMDocument (PHP), atau DocumentBuilderFactory (Java) tanpa mematikan DTD.

| # [VULNERABLE - Python lxml] parser = etree.XMLParser(resolve_entities=True) doc = etree.fromstring(xml_input, parser) # [PATCHED - Python] Gunakan defusedxml import defusedxml.ElementTree as ET doc = ET.fromstring(xml_input) |
| :--- |

## 15. Prototype Pollution (JavaScript / Node.js)

**Dampak A&D: **Mengubah properti Object.prototype sehingga memengaruhi logika autentikasi di seluruh aplikasi.

**Pola Deteksi: **Fungsi recursive merge / clone objek JSON tanpa memblokir __proto__, constructor, dan prototype.

| // [VULNERABLE - JS] function merge(dst, src) { for (let k in src) { if (typeof src[k] === 'object') merge(dst[k], src[k]); else dst[k] = src[k]; } } // [PATCHED - JS] Tolak kunci berbahaya for (let k in src) { if (k === '__proto__' \|\| k === 'constructor' \|\| k === 'prototype') continue; ... } |
| :--- |

## 16. CSRF & Open Redirect

**Dampak A&D: **CSRF memaksa admin bot melakukan aksi sensitif; Open Redirect membocorkan token OAuth/sesi.

**Pola Deteksi: **Form POST mengubah state tanpa token CSRF; redirect() menerima parameter URL eksternal.

| # [VULNERABLE - Open Redirect] return redirect(request.args.get('next')) # [PATCHED - Hanya izinkan relative URL] next_url = request.args.get('next', '/') if urlparse(next_url).netloc != '' or urlparse(next_url).scheme != '': next_url = '/' return redirect(next_url) |
| :--- |

## 17. Weak Cryptography & Insecure Randomness

**Dampak A&D: **Prediksi token reset password/sesi yang dihasilkan oleh PRNG standar (Mersenne Twister).

**Pola Deteksi: **Penggunaan modul random (Python) atau Math.random() (JS) untuk membuat token, OTP, atau secret key.

| # [VULNERABLE - Python] token = ''.join(random.choices('abcdef0123456789', k=32)) # [PATCHED - Python] Gunakan modul secrets (CSPRNG) import secrets token = secrets.token_hex(16) |
| :--- |

## 18. ReDoS (Regular Expression Denial of Service)

**Dampak A&D: **Membuat service down (gagal SLA di A&D CTF) hanya dengan mengirim string pendek ke regex rentan.

**Pola Deteksi: **Regex dengan nested quantifiers seperti (a+)+, (a|aa)+, atau ([a-zA-Z]+)* pada input user.

| # [VULNERABLE - Python] re.match(r'^([a-zA-Z0-9]+)+$', user_input) # Input 'aaaaaaaaaaaaaaaaaaaa!' bikin CPU 100% # [PATCHED - Hilangkan nested quantifier & batasi panjang input] if len(user_input) > 100: abort(400) re.match(r'^[a-zA-Z0-9]+$', user_input) |
| :--- |

## 19. GraphQL Introspection & Query Batching/Depth Abuse

**Dampak A&D: **Penyerang memetakan seluruh skema rahasia atau melakukan brute-force OTP dalam 1 HTTP request.

**Pola Deteksi: **Endpoint /graphql mengizinkan __schema introspection dan array query batching tanpa batas kedalaman.

| // [VULNERABLE - Apollo / Express GraphQL] app.use('/graphql', graphqlHTTP({ schema: MySchema, graphiql: true })); // [PATCHED - Matikan GraphiQL/Introspection & batasi depth] app.use('/graphql', graphqlHTTP({ schema: MySchema, graphiql: false, validationRules: [NoIntrospection, depthLimit(5)] })); |
| :--- |

## 20. Cross-Site WebSocket Hijacking (CSWSH)

**Dampak A&D: **Situs berbahaya membuka koneksi WebSocket ke server target menggunakan cookie sesi korban.

**Pola Deteksi: **Server WebSocket menerima koneksi handshake tanpa memeriksa header Origin.

| // [VULNERABLE - Node.js ws] wss.on('connection', (ws, req) => { /* Langsung terima pesan */ }); // [PATCHED - Validasi Origin header saat koneksi] wss.on('connection', (ws, req) => { if (req.headers.origin !== 'https://trusted-domain.com') { ws.close(); return; } }); |
| :--- |

## 21. CRLF Injection / HTTP Response Splitting

**Dampak A&D: **Menyuntikkan header Set-Cookie palsu atau XSS melalui karakter \r\n (Carriage Return Line Feed).

**Pola Deteksi: **Memasukkan input pengguna langsung ke nilai header HTTP respons.

| # [VULNERABLE - Python Flask] resp.headers['X-Custom-User'] = request.args.get('user') # [PATCHED - Bersihkan karakter newline \r dan \n] clean_user = request.args.get('user', '').replace('\r', '').replace('\n', '') resp.headers['X-Custom-User'] = clean_user |
| :--- |

## 22. CORS Misconfiguration

**Dampak A&D: **Membocorkan data API sensitif ke domain penyerang melalui browser korban.

**Pola Deteksi: **Memantulkan header Origin secara membabi buta disertai Access-Control-Allow-Credentials: true.

| # [VULNERABLE - Python] resp.headers['Access-Control-Allow-Origin'] = request.headers.get('Origin') resp.headers['Access-Control-Allow-Credentials'] = 'true' # [PATCHED - Cocokkan dengan whitelist domain] ALLOWED = {'https://app.example.com'} origin = request.headers.get('Origin') if origin in ALLOWED: resp.headers['Access-Control-Allow-Origin'] = origin resp.headers['Access-Control-Allow-Credentials'] = 'true' |
| :--- |

## 23. Type Juggling & Loose Comparison (PHP & JS)

**Dampak A&D: **Authentication bypass (misal hash MD5 '0e...' dianggap sama dengan '0e...' pada operator == di PHP).

**Pola Deteksi: **Penggunaan operator == atau != alih-alih === atau !== saat membandingkan token, password, atau hash.

| // [VULNERABLE - PHP] if ($_POST['token'] == $secret_token) { grant_admin(); } // Jika token = 0 (int), bisa bypass! // [PATCHED - PHP] Gunakan hash_equals() (constant-time) atau === if (is_string($_POST['token']) && hash_equals($secret_token, $_POST['token'])) { grant_admin(); } |
| :--- |

## 24. Buffer Overflow & Format String (C/C++ Binary A&D)

**Dampak A&D: **Control flow hijacking (menimpa return address / GOT) untuk mengeksekusi shellcode atau fungsi win().

**Pola Deteksi: **gets(), strcpy(), strcat(), sprintf(), scanf("%s"), dan printf(user_input) tanpa format specifier.

| // [VULNERABLE - C] char buf[64]; gets(buf); printf(buf); // [PATCHED - C] Batasi ukuran baca & selalu gunakan format specifier char buf[64]; fgets(buf, sizeof(buf), stdin); printf("%s", buf); |
| :--- |

## 25. Integer Overflow / Underflow (C/C++)

**Dampak A&D: **Bypass pengecekan ukuran buffer sehingga memicu heap/stack buffer overflow.

**Pola Deteksi: **Perkalian atau penjumlahan ukuran memori tanpa mengecek batas maksimum tipe data integer.

| // [VULNERABLE - C] size_t total = count * sizeof(Item); // Jika count sangat besar, total wrap-around jadi kecil! Item *arr = malloc(total); // [PATCHED - C] Cek overflow sebelum perkalian if (count > SIZE_MAX / sizeof(Item)) { exit(1); } Item *arr = malloc(count * sizeof(Item)); |
| :--- |

## 26. Use-After-Free (UAF) & Double Free (C/C++)

**Dampak A&D: **Heap exploitation untuk arbitrary write dan RCE pada layanan binary.

**Pola Deteksi: **Memanggil free(ptr) namun pointer masih digunakan kembali atau di-free dua kali.

| // [VULNERABLE - C] free(session_ptr); // Jika terjadi error handling di bawahnya: free(session_ptr); // Double Free! // [PATCHED - C] Selalu set pointer menjadi NULL setelah free() free(session_ptr); session_ptr = NULL; |
| :--- |

## 27. Zip Slip (Archive Extraction Traversal)

**Dampak A&D: **Menimpa file penting aplikasi (seperti app.py atau authorized_keys) saat mengekstrak file .zip/.tar.

**Pola Deteksi: **zipfile.extractall() atau tarfile.extractall() pada arsip unggahan pengguna tanpa memeriksa nama file di dalamnya.

| # [VULNERABLE - Python] with zipfile.ZipFile(uploaded_zip, 'r') as zf: zf.extractall('/app/uploads') # File bernama '../../app.py' akan menimpa kode server! # [PATCHED - Python] Validasi setiap entry sebelum diekstrak base = os.path.realpath('/app/uploads') with zipfile.ZipFile(uploaded_zip, 'r') as zf: for member in zf.namelist(): dest = os.path.realpath(os.path.join(base, member)) if not dest.startswith(base + os.sep): abort(403) zf.extractall(base) |
| :--- |

## 28. Information Disclosure & Debug Mode Enabled

**Dampak A&D: **Werkzeug debugger RCE (PIN bypass/console), kebocoran stack trace, environment variables, dan source code.

**Pola Deteksi: **app.run(debug=True), APP_DEBUG=true di .env, atau menampilkan str(e) lengkap ke respons HTTP.

| # [VULNERABLE - Python Flask] app.run(host='0.0.0.0', port=5000, debug=True) # [PATCHED - Matikan debug mode & sembunyikan detail error internal] app.run(host='0.0.0.0', port=5000, debug=False) |
| :--- |
