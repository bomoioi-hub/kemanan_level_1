# Metodologi

## Dua tahap

1. **Pemindai lokal.** Aturan deterministik membaca berkas baris demi baris tanpa memakai token AI.
2. **Analis AI.** Memverifikasi temuan P0 dan P1, menilai konteks, dan menambah temuan yang tidak dapat dikenali pola.

Pemindai mencakup SAST berbasis pola, deteksi rahasia, serta peninjauan konfigurasi. SCA penuh memerlukan alat luar yang diizinkan. Pengujian dinamis terbatas pada satu permintaan GET.

## Penilaian risiko

`Risk Score = Likelihood x Impact`, masing-masing 1 sampai 5.

| Skor | Tingkat | Prioritas |
|---|---|---|
| 1-4 | 1 Sangat Rendah | P4 |
| 5-8 | 2 Rendah | P3 |
| 9-12 | 3 Sedang | P2 |
| 13-19 | 4 Tinggi | P1 |
| 20-25 | 5 Kritis | P0 |

Matriks ini adalah kebijakan internal dan bukan CVSS. ASAS tidak menghitung skor CVSS. Perhatikan satu sifat matriks: dampak 5 dengan kemungkinan 1 hanya bernilai 5 (Rendah). Untuk aplikasi kritis, tinjau temuan berdampak 5 secara terpisah.

Likelihood disesuaikan oleh dua hal:

- naik menjadi 5 bila input permintaan terlihat mengalir ke query atau perintah pada fungsi yang sama;
- turun 2 bila berkas berada di folder uji.

## Status kontrol

- PASS otomatis hanya diberikan pada kontrol yang memiliki aturan khusus, dan berarti "pola tidak ditemukan".
- Adanya kode pelindung hanya menghasilkan NEEDS REVIEW beserta penunjuk baris, karena keberadaan fungsi belum membuktikan pemakaiannya benar.
- Penilaian manual gugur otomatis bila berkas buktinya berubah.

## Acuan

| Standar | Versi | Pemakaian |
|---|---|---|
| OWASP Top 10 | 2025 | Kategori pada setiap aturan |
| CWE | nomor per aturan | Jenis kelemahan |
| OWASP API Security Top 10 | 2023 | Modul API |
| UU Pelindungan Data Pribadi | UU No. 27 Tahun 2022 | Modul privasi |

OWASP ASVS, NIST CSF, ISO/IEC 27001, dan ISO/IEC 27002 dapat menjadi rujukan lanjutan, tetapi aturan ASAS belum dipetakan ke klausulnya. Karena itu laporan tidak mencantumkan nomor klausul standar tersebut.

## Uji pada kode nyata

Pengamatan pada 27 Desember 2026 terhadap commit terbaru saat itu:

| Proyek | Berkas | Hasil |
|---|---:|---|
| DVWA (sengaja rentan) | 235 | SQL Injection, command injection, XSS, unggahan, dan hash MD5 terdeteksi |
| laravel/laravel | 48 | Tidak ada temuan di atas tingkat Rendah |
| monicahq/monica | 11.114 | Tidak ada temuan Tinggi atau Kritis; raw query internal dinilai Sedang untuk ditinjau |

Tabel ini bukan pengukuran presisi atau recall. Pada DVWA, versi "impossible" untuk command injection juga ditandai padahal inputnya sudah divalidasi. Temuan semacam itu harus digugurkan pada tahap verifikasi.

Pada lingkungan uji dengan dua inti CPU, audit penuh memproses sekitar 100 berkas per detik. Audit ulang Monica tanpa perubahan selesai dalam 6 detik.

## Hemat token

`SKILL.md` berukuran 661 token dan setiap modul 243 sampai 400 token, dihitung dengan tokenizer `o200k_base`. Jumlah pada Claude dan Gemini dapat berbeda. Penghematan total bergantung pada proyek dan belum diukur, sehingga tidak diklaim dalam persentase.

## Keterbatasan

- Pelacakan input hanya dalam satu fungsi dan satu berkas. Aliran antarberkas tidak terlihat.
- Pelacakan tidak membedakan jenis sanitasi: fungsi pengaman untuk HTML dapat menghentikan pelacakan SQL.
- Pemanggilan yang terpecah ke beberapa baris dapat terlewat.
- Aturan "tidak ditemukan" bergantung pada nama fungsi yang lazim.
- Kelemahan logika bisnis dan otorisasi memerlukan pembacaan kode.
- Penyamaran mengenali pola umum, bukan semua bentuk rahasia.
- Dukungan mobile, IoT, cloud, dan aplikasi AI terbatas pada kelemahan konfigurasi umum.
