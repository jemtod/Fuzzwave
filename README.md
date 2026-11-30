# Fuzzwave

Fuzzwave adalah tool pengujian parameter HTTP yang berjalan secara lokal.
Engine Rust mengirim payload melalui query parameter, memeriksa respons, dan
menyimpan indikasi temuan. Dashboard menampilkan progress serta evidence melalui
REST API dan WebSocket.

Tool ini membantu pemeriksaan awal terhadap refleksi input, pesan error database
atau template, dan marker isi file sistem. Hasil detector merupakan **indikasi**,
bukan konfirmasi kerentanan. Setiap temuan perlu diverifikasi secara manual.

> Gunakan hanya pada target milik sendiri atau target dengan izin pengujian
> yang jelas. Pembuatan job memerlukan `authorization_confirmed: true`.

## Fitur

- Worker pool dengan concurrency yang dapat diatur.
- Katalog payload untuk `xss`, `sqli`, `ssti`, dan `path_traversal`.
- Deteksi refleksi payload, pesan error, dan marker file dari respons.
- Dashboard untuk membuat job, melihat progress, memfilter severity, dan membuka evidence.
- Pembaruan live melalui WebSocket dengan fallback snapshot REST.
- Buka kembali job menggunakan UUID selama engine yang sama masih berjalan.
- Pengujian otomatis menggunakan target HTTP lokal tiruan.

### Kategori deteksi

| Kategori | Yang diperiksa | Batas interpretasi |
| --- | --- | --- |
| `xss` | Payload dipantulkan dalam body respons | Refleksi input belum membuktikan eksekusi JavaScript. |
| `sqli` | Pola pesan error database | Pesan error belum membuktikan SQL injection yang dapat dieksploitasi. |
| `ssti` | Pola pesan error template | Belum melakukan konfirmasi evaluasi ekspresi template. |
| `path_traversal` | Marker isi file Unix atau Windows | Hasil perlu dibandingkan dengan perilaku normal target. |

## Prasyarat

- Rust toolchain dengan `cargo`.
- Node.js 22.12+ atau 24+ dan npm untuk dashboard.
- Python 3 hanya jika ingin menjalankan contoh target lab di bawah.
- Chromium Playwright hanya untuk menjalankan tes browser.

## Instalasi dan menjalankan

Clone proyek:

```bash
git clone https://github.com/jemtod/Fuzzwave.git
cd Fuzzwave
```

Jalankan engine pada terminal pertama:

```bash
cd engine
cargo run --release
```

Engine menggunakan `http://127.0.0.1:8080`. Verifikasi dari terminal lain:

```bash
curl http://127.0.0.1:8080/health
# ok
```

Jalankan dashboard pada terminal kedua, dari root proyek:

```bash
cd dashboard
npm ci
npm run dev
```

Buka **http://127.0.0.1:5173** di browser. Dashboard dan engine secara default
hanya mendengarkan pada loopback.

## Menggunakan dashboard

1. Isi **URL target** dengan endpoint HTTP atau HTTPS yang Anda miliki izinnya.
2. Isi **Parameter query**, dipisahkan koma atau baris baru, misalnya `q, search`.
3. Pilih kategori payload dan concurrency.
4. Periksa estimasi request, lalu centang konfirmasi izin.
5. Pilih **Jalankan job**.
6. Pantau status dan progress di panel hasil. Pilih severity untuk menyaring
   temuan, lalu buka baris finding untuk membaca payload dan evidence.

Konfirmasi izin direset setelah job berhasil dibuat. Payload dan evidence
ditampilkan sebagai teks, bukan dirender sebagai HTML.

ID job disimpan pada fragment URL. Reload halaman akan membuka kembali job
tersebut. Untuk job lain, masukkan UUID pada **Buka job dengan ID**. Cara ini
hanya berlaku selama engine belum dihentikan atau dimulai ulang.

WebSocket memicu pembaruan snapshot; dashboard juga mengambil snapshot REST
setiap 2 detik selama job berjalan. Jika koneksi live putus, dashboard tetap
memakai REST dan mencoba menghubungkan WebSocket kembali dengan backoff
hingga 15 detik.

### Mencoba dengan target lab lokal

Contoh berikut menjalankan endpoint yang sengaja memantulkan query parameter
sebagai teks. Jalankan pada terminal terpisah untuk mencoba kategori `xss`
tanpa mengirim request ke layanan eksternal:

```bash
python3 - <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        query = parse_qs(urlparse(self.path).query)
        body = "\n".join(value for values in query.values() for value in values)
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

HTTPServer(("127.0.0.1", 3000), Echo).serve_forever()
PY
```

Gunakan target `http://127.0.0.1:3000/echo`, parameter `q`, dan kategori `xss`.
Katalog saat ini memiliki dua payload per kategori, sehingga konfigurasi ini
menghasilkan dua request. Refleksi yang terdeteksi pada lab ini tidak berarti
JavaScript dieksekusi.

## Menggunakan REST API

| Metode | Endpoint | Fungsi |
| --- | --- | --- |
| `GET` | `/health` | Memeriksa engine; respons teks `ok`. |
| `POST` | `/jobs` | Membuat dan otomatis menjalankan job. |
| `GET` | `/jobs/{id}` | Membaca konfigurasi, status, dan progress job. |
| `GET` | `/jobs/{id}/findings` | Membaca array finding yang tersimpan. |
| WebSocket | `/jobs/{id}/live` | Berlangganan event job yang sedang berjalan. |

Contoh pembuatan job untuk lab lokal di atas:

```bash
curl -X POST http://127.0.0.1:8080/jobs \
  -H 'Content-Type: application/json' \
  -d '{
    "target_url": "http://127.0.0.1:3000/echo",
    "parameters": ["q"],
    "payload_categories": ["xss"],
    "concurrency": 2,
    "authorization_confirmed": true
  }'
```

Respons sukses menggunakan HTTP `201` dan memuat objek job dengan `id` berupa
UUID serta status awal `pending`. Worker menjalankan job di background.
Gunakan UUID tersebut untuk membaca hasil:

```bash
JOB_ID='ganti-dengan-uuid-dari-respons'
curl "http://127.0.0.1:8080/jobs/$JOB_ID"
curl "http://127.0.0.1:8080/jobs/$JOB_ID/findings"
```

Status job adalah `pending`, `running`, `completed`, atau `failed`.
`progress.total_payloads` menghitung seluruh kombinasi parameter dan payload;
`progress.sent` menghitung unit request yang sudah selesai diproses, termasuk
yang gagal. `progress.findings_count` menghitung finding yang tersimpan.

Jika satu atau lebih request gagal, status akhir job menjadi `failed`.
Request lainnya tetap diproses dan finding yang terkumpul tetap tersedia.
HTTP error dari target sendiri tidak otomatis menjadi kegagalan transport;
body respons tetap diperiksa detector.

### Event WebSocket

Hubungkan klien WebSocket ke `ws://127.0.0.1:8080/jobs/{id}/live`.
Bentuk event:

```json
{"event":"progress_update","data":{"sent":1,"total":2}}
```

Event `finding_detected` memiliki field `data` berisi objek finding:
`id`, `category`, `parameter`, `payload_used`, `evidence`, `severity`, dan
`timestamp`. Severity menggunakan `info`, `low`, `medium`, atau `high`.

```json
{"event":"job_completed"}
```

`job_completed` menandai proses berakhir, termasuk job yang gagal. Baca status
akhir melalui REST. Event hanya dikirim ke subscriber yang sedang terhubung,
tanpa replay; gunakan REST untuk memulihkan snapshot yang terlewat.

## Konfigurasi dan batas

| Pengaturan | Nilai saat ini |
| --- | --- |
| Metode request target | `GET`, payload ditambahkan ke query parameter |
| Concurrency default | 5; nilai API `0` juga menggunakan default |
| Concurrency maksimum | 50 per job |
| Timeout | 5 detik per request |
| Jeda pengiriman | Minimal 100 ms antar giliran dalam satu job |
| Parameter maksimum | 100 per job |
| Request maksimum | 500 per job |
| Katalog | 2 payload per kategori |
| Redirect target | Tidak diikuti |

Kategori duplikat, nama parameter kosong, URL non-HTTP(S), serta request yang
melampaui batas ditolak oleh API. Dashboard juga menolak nama parameter duplikat.
Batas concurrency dan rate limit berlaku per job, bukan gabungan seluruh job.

Untuk mengubah alamat engine:

```bash
cd engine
cargo run --release -- --bind 127.0.0.1:9090
# Alternatif: FUZZWAVE_BIND=127.0.0.1:9090 cargo run --release
```

Sesuaikan tujuan proxy dashboard pada terminal dashboard:

```bash
FUZZWAVE_ENGINE_URL=http://127.0.0.1:9090 npm run dev
```

Proxy `/api` meneruskan REST dan upgrade WebSocket ke engine. Engine tidak perlu
diubah menjadi CORS terbuka untuk menjalankan dashboard lokal.

## Build dan pengujian

Pemeriksaan engine:

```bash
cd engine
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings
```

Build dashboard:

```bash
cd dashboard
npm ci
npm run build
npm run preview
```

Preview lokal tersedia di `http://127.0.0.1:4173` dan memakai proxy engine yang
sama. Untuk hosting lain, server hosting harus meneruskan `/api` dan upgrade
WebSocket ke engine. Folder `dist` saja tidak menyediakan proxy.

Tes browser desktop dan mobile:

```bash
cd dashboard
npx playwright install chromium
npm test
```

Suite browser menjalankan engine pada port 28080, target tiruan pada 18081,
dan dashboard pada 5174. Pastikan ketiga port tersebut kosong. Seluruh request
pengujian menuju loopback. Cakupan tes meliputi pembuatan job, event WebSocket,
fallback REST, reload, filter severity, validasi, kegagalan koneksi, keyboard,
dan layout pada beberapa lebar layar.

## Struktur proyek

```text
engine/
  src/api/          REST API, state job, dan publisher WebSocket
  src/fuzzer/       Katalog payload, worker HTTP, dan worker pool
  src/detector/     Detector berbasis isi respons
  src/types.rs      Kontrak data API
  src/main.rs       Konfigurasi dan startup engine
dashboard/
  src/types/        Kontrak TypeScript yang mengikuti tipe engine
  src/api.ts        Klien REST dan URL WebSocket
  src/main.ts       Form job dan monitoring hasil
  src/style.css     Layout dashboard
  tests/            Tes browser dan target lokal tiruan
```

## Batasan saat ini

- Data job dan finding hanya berada di memori; hilang ketika engine berhenti.
- Belum tersedia pembatalan job, daftar seluruh job, atau penyimpanan permanen.
- Membuka job lain di dashboard tidak menghentikan job sebelumnya.
- Belum mendukung request body, metode selain GET, header autentikasi target,
  atau sesi login target.
- Payload ditambahkan ke query; parameter yang sudah ada pada URL tidak diganti.
- Detector belum membandingkan baseline respons, sehingga false positive dan
  false negative tetap mungkin.
- API belum memiliki autentikasi pengguna. Pertahankan bind loopback; jangan
  mengekspos engine atau dashboard langsung ke jaringan publik.

## Pemecahan masalah

| Masalah | Pemeriksaan |
| --- | --- |
| Engine tidak terjangkau | Jalankan engine dan periksa `/health`; cocokkan `FUZZWAVE_ENGINE_URL` jika port diubah. |
| Job berakhir `failed` | Pastikan target bisa dijangkau dari komputer engine dan merespons sebelum timeout. |
| ID job tidak ditemukan | Periksa UUID dan pastikan engine belum dimulai ulang. |
| Koneksi live terputus | Dashboard memakai REST sementara; periksa dukungan upgrade WebSocket pada proxy. |
| Port sudah digunakan | Hentikan proses milik Anda yang memakai port tersebut atau gunakan konfigurasi port lain. |
| npm gagal menulis cache | Gunakan direktori writable, misalnya `npm ci --cache /tmp/fuzzwave-npm`. |
| Cargo gagal menulis cache | Jalankan dengan `CARGO_HOME=/tmp/fuzzwave-cargo cargo test` jika cache default tidak writable. |
