# Laporan Ringkas Audit Keamanan

| Butir | Keterangan |
|---|---|
| Aplikasi | contoh-absensi |
| Teknologi | Laravel, MySQL/MariaDB, GPS, Kamera, Absensi, Biometrik, REST API |
| Perintah | AUDIT SECURITY |
| Mode | ECO |
| Status | Partial, cakupan kontrol 15% |
| Tanggal | 27 Desember 2026 pukul 02:19 (UTC+07:00) |

## Distribusi Risiko

| Tingkat | Jumlah | Porsi |
|---|---|---|
| 1 Sangat Rendah | 5 | 16% |
| 2 Rendah | 4 | 12% |
| 3 Sedang | 17 | 53% |
| 4 Tinggi | 5 | 16% |
| 5 Kritis | 1 | 3% |

## Temuan

| ID | Risiko | Lokasi | Masalah | Prioritas | Status |
|---|---|---|---|---|---|
| DB-002 | Kritis (25) | public/login.php:3 | SQL Injection: input pengguna langsung di query | P0 | FAIL |
| AUTH-004 | Tinggi (16) | public/login.php:5 | Kata sandi di-hash dengan fungsi cepat (MD5/SHA) | P1 | FAIL |
| GPS-002 | Tinggi (16) | (proyek) | Tidak ditemukan validasi area di sisi server | P1 | NEEDS REVIEW |
| GPS-005 | Tinggi (16) | app/Http/Controllers/AbsensiController.php:19 | Status di dalam area dipercaya dari klien | P1 | WARNING |
| SEC-008 | Tinggi (16) | public/login.php:6 | XSS: input pengguna dicetak tanpa escaping | P1 | FAIL |
| ATT-003 | Tinggi (15) | app/Http/Controllers/AbsensiController.php:25 | Identitas pegawai diambil dari permintaan | P1 | WARNING |
| API-001 | Sedang (12) | routes/api.php:6 | Rute tulis API tanpa middleware autentikasi | P2 | NEEDS REVIEW |
| ATT-004 | Sedang (12) | app/Http/Controllers/AbsensiController.php:26 | Waktu absensi diambil dari klien | P2 | WARNING |
| ATT-005 | Sedang (12) | app/Http/Controllers/AbsensiController.php:33 | Aksi persetujuan tanpa pemeriksaan atasan | P2 | NEEDS REVIEW |
| AUTH-001 | Sedang (12) | app/Http/Controllers/AbsensiController.php:35 (+1 lokasi) | Data diambil dari ID tanpa pemeriksaan kepemilikan | P2 | NEEDS REVIEW |
| AUTH-003 | Sedang (12) | public/login.php:3 | ID dari URL dipakai tanpa pemeriksaan sesi | P2 | NEEDS REVIEW |
| CAM-003 | Sedang (12) | app/Http/Controllers/AbsensiController.php:23 | Rekaman disimpan di penyimpanan publik | P2 | WARNING |
| CAM-004 | Sedang (12) | resources/views/absen.blade.php:2 | Foto atau video dapat dipilih dari galeri | P2 | NEEDS REVIEW |
| DB-001 | Sedang (12) | public/login.php:2 | Koneksi basis data memakai root tanpa kata sandi | P2 | WARNING |
| PRIV-003 | Sedang (12) | database/migrations/2026_01_01_000000_create_absensi_table.php:15 | Kolom biometrik kemungkinan tanpa enkripsi | P2 | NEEDS REVIEW |
| SEC-006 | Sedang (12) | app/Http/Controllers/AbsensiController.php:23 | Nama berkas asli dipakai saat unggah | P2 | WARNING |
| ATT-001 | Sedang (9) | (proyek) | Tidak ditemukan audit trail perubahan absensi | P2 | NEEDS REVIEW |
| ATT-002 | Sedang (9) | (proyek) | Tidak ditemukan pencegahan absensi ganda | P2 | NEEDS REVIEW |
| CAM-001 | Sedang (9) | (proyek) | Tidak ditemukan pengelolaan masa retensi rekaman | P2 | NEEDS REVIEW |
| CAM-002 | Sedang (9) | app/Http/Controllers/AbsensiController.php:16 | Validasi berkas kamera tidak membatasi jenis | P2 | WARNING |
| GPS-001 | Sedang (9) | (proyek) | Akurasi GPS tidak diperiksa di server | P2 | NEEDS REVIEW |
| PRIV-002 | Sedang (9) | app/Http/Controllers/AbsensiController.php:18 | Data sensitif ditulis ke log | P2 | WARNING |
| GPS-003 | Rendah (6) | app/Http/Controllers/AbsensiController.php:14 (+1 lokasi) | Validasi koordinat tanpa batas rentang | P3 | FAIL |
| PRIV-001 | Rendah (6) | (proyek) | Tidak ditemukan persetujuan atau kebijakan privasi | P3 | NEEDS REVIEW |
| SEC-007 | Rendah (6) | composer.json | Lock file dependency tidak ada | P3 | WARNING |
| SEC-001 | Sangat Rendah (4) | (proyek) | Header Content-Security-Policy tidak ditemukan di kode | P4 | NEEDS REVIEW |
| SEC-002 | Sangat Rendah (4) | (proyek) | Header X-Frame-Options / frame-ancestors tidak ditemukan di kode | P4 | NEEDS REVIEW |
| SEC-003 | Sangat Rendah (4) | (proyek) | Header Permissions-Policy tidak ditemukan di kode | P4 | NEEDS REVIEW |
| SEC-005 | Sangat Rendah (4) | (proyek) | Header X-Content-Type-Options tidak ditemukan di kode | P4 | NEEDS REVIEW |
| SEC-004 | Sangat Rendah (2) | (proyek) | Header Referrer-Policy tidak ditemukan di kode | P4 | NEEDS REVIEW |

## Rekomendasi

1. Gunakan prepared statement dengan parameter terikat. (DB-002)
2. Gunakan password_hash() atau Hash::make(). (AUTH-004)
3. Tambahkan pemeriksaan point-in-polygon di server. (GPS-002)
4. Hitung ulang polygon atau jarak di server dari koordinat mentah. (GPS-005)
5. Bungkus dengan htmlspecialchars($v, ENT_QUOTES, 'UTF-8'). (SEC-008)
6. Ambil ID dari sesi atau token, misalnya auth()-&gt;id(). (ATT-003)
7. Kelompokkan rute dengan middleware auth:sanctum atau setara. (API-001)
8. Gunakan waktu server; waktu klien hanya sebagai pembanding. (ATT-004)
9. Periksa hubungan atasan-bawahan lewat Policy. (ATT-005)
10. Gunakan Policy ($this-&gt;authorize) atau batasi query pada relasi pengguna. (AUTH-001, AUTH-002)

## Keterbatasan

- Analisis statis tidak membuktikan bahwa kelemahan dapat dieksploitasi, dan tidak adanya temuan bukan bukti aplikasi aman.
- 59 kontrol belum diuji dan 25 kontrol memerlukan tinjauan konteks.
- Tidak ada pengujian dinamis yang dijalankan.
- Kerentanan versi dependency belum diperiksa terhadap basis data advisory.
