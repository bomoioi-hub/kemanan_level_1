# LAPORAN AUDIT KEAMANAN APLIKASI

Aplikasi: contoh-absensi. Dibuat dengan AI Security Audit Skill (ASAS).

## 1. Identitas Aplikasi

| Butir | Keterangan |
|---|---|
| Aplikasi | contoh-absensi |
| Teknologi | Laravel, MySQL/MariaDB, GPS, Kamera, Absensi, Biometrik, REST API |
| Perintah | AUDIT SECURITY |
| Mode | ECO |
| Status | Partial, cakupan kontrol 15% |

## 2. Tanggal Audit

27 Desember 2026 pukul 02:19 (UTC+07:00)

## 3. Ruang Lingkup

Modul aktif: level-1, level-2, authentication, authorization, api, database, gps, camera, attendance, privacy, laravel, server.

Berkas dibaca pada audit ini: 8 dari 8 berkas teks (penuh).

## 4. Metodologi

Pemeriksaan utama adalah analisis statis dengan aturan lokal. Skor risiko dihitung sebagai Likelihood x Impact (skala 1-5) menurut kebijakan internal ASAS dan bukan skor CVSS.

Sumber temuan pada laporan ini: analisis statis.

## 5. Teknologi yang Digunakan

| Teknologi | Dasar deteksi |
|---|---|
| laravel | artisan |
| gps | app/Http/Controllers/AbsensiController.php |
| attendance | app/Http/Controllers/AbsensiController.php |
| api | app/Http/Controllers/AbsensiController.php |
| biometric | database/migrations/2026_01_01_000000_create_absensi_table.php |
| mysql | public/login.php |
| camera | resources/views/absen.blade.php |

## 6. Executive Summary

Terdapat 32 temuan terbuka, 6 di antaranya berisiko Tinggi atau Kritis. 0 temuan telah diverifikasi dan 0 telah diperbaiki.

Sebanyak 25 kontrol masih perlu ditinjau dan 59 belum diuji, sehingga angka di atas belum menggambarkan seluruh risiko aplikasi.

## 7. Cakupan Pemeriksaan

| Status kontrol | Jumlah |
|---|---|
| PASS | 2 |
| FAIL | 4 |
| WARNING | 9 |
| NOT TESTED | 59 |
| NEEDS REVIEW | 25 |

| Kontrol | Pemeriksaan | Status | Dasar |
|---|---|---|---|
| C1-01 | Security headers | NEEDS REVIEW | SEC-002 |
| C1-02 | Content Security Policy | NEEDS REVIEW | SEC-001 |
| C1-03 | X-Content-Type-Options | NEEDS REVIEW | SEC-005 |
| C1-04 | Referrer Policy | NEEDS REVIEW | SEC-004 |
| C1-05 | Permissions Policy | NEEDS REVIEW | SEC-003 |
| C1-06 | Informasi versi server | NOT TESTED | - |
| C1-07 | Informasi versi framework | NOT TESTED | - |
| C1-08 | Informasi teknis yang terekspos | PASS | Tidak ada pola yang terdeteksi pada kode |
| C1-09 | Pesan kesalahan terlalu informatif | NOT TESTED | - |
| C1-10 | Konfigurasi debug | PASS | Tidak ada pola yang terdeteksi pada kode |
| C1-11 | Konfigurasi cache | NOT TESTED | - |
| C1-12 | Atribut keamanan cookie | NOT TESTED | - |
| C1-13 | Dokumentasi keamanan | NOT TESTED | - |
| C1-14 | Konfigurasi logging | WARNING | PRIV-002 |
| C1-15 | Pengelolaan file sementara | NOT TESTED | - |
| C1-16 | Konfigurasi direktori publik | NOT TESTED | - |
| C1-17 | Kebijakan privasi | NOT TESTED | - |
| C1-18 | Konfigurasi environment | NOT TESTED | - |
| C1-19 | Informasi sensitif dalam dokumentasi | NOT TESTED | - |
| C1-20 | Konfigurasi keamanan belum optimal | NOT TESTED | - |
| C2-01 | Autentikasi | NOT TESTED | - |
| C2-02 | Otorisasi | NOT TESTED | - |
| C2-03 | Role-Based Access Control | NOT TESTED | - |
| C2-04 | Kebijakan kata sandi | NOT TESTED | - |
| C2-05 | Hashing kata sandi | FAIL | AUTH-004 |
| C2-06 | Manajemen sesi | NOT TESTED | - |
| C2-07 | Masa berlaku sesi | NOT TESTED | - |
| C2-08 | Pembatasan percobaan login | NOT TESTED | - |
| C2-09 | Penguncian akun | NOT TESTED | - |
| C2-10 | Validasi input | NEEDS REVIEW | app/Http/Controllers/AbsensiController.php:13 |
| C2-11 | Output encoding | NOT TESTED | - |
| C2-12 | Pencegahan SQL Injection | FAIL | DB-002 |
| C2-13 | Pencegahan XSS | FAIL | SEC-008 |
| C2-14 | Perlindungan CSRF | NOT TESTED | - |
| C2-15 | Validasi unggahan | WARNING | SEC-006 |
| C2-16 | Validasi jenis berkas | NOT TESTED | - |
| C2-17 | Batas ukuran berkas | NOT TESTED | - |
| C2-18 | Autentikasi API | NEEDS REVIEW | API-001 |
| C2-19 | Otorisasi API | NOT TESTED | - |
| C2-20 | Pembatasan laju API | NOT TESTED | - |
| C2-21 | Konfigurasi CORS | NOT TESTED | - |
| C2-22 | Manajemen token | NOT TESTED | - |
| C2-23 | Manajemen rahasia | NOT TESTED | - |
| C2-24 | Konfigurasi environment | NOT TESTED | - |
| C2-25 | Kerentanan dependency | WARNING | SEC-007 |
| C2-26 | Hak akses basis data | WARNING | DB-001 |
| C2-27 | Audit trail | NOT TESTED | - |
| C2-28 | Security logging | NEEDS REVIEW | app/Http/Controllers/AbsensiController.php:18 |
| C2-29 | Enkripsi data | NOT TESTED | - |
| C2-30 | Privasi data | NOT TESTED | - |
| C2-31 | Keamanan cadangan | NOT TESTED | - |
| C2-32 | Siklus hidup akun | NOT TESTED | - |
| C2-33 | Kontrol akses | NEEDS REVIEW | AUTH-001, AUTH-002, AUTH-003 |
| C2-34 | Retensi data | NOT TESTED | - |
| C2-35 | Penanganan galat | NOT TESTED | - |
| C-GPS-01 | Validasi koordinat | FAIL | GPS-003, GPS-004 |
| C-GPS-02 | Validasi polygon area | NOT TESTED | - |
| C-GPS-03 | Validasi lokasi di sisi server | WARNING | GPS-002, GPS-005 |
| C-GPS-04 | Validasi akurasi GPS | NEEDS REVIEW | GPS-001 |
| C-GPS-05 | Konsistensi lokasi dan waktu | NOT TESTED | - |
| C-GPS-06 | Pengelolaan riwayat lokasi | NOT TESTED | - |
| C-GPS-07 | Perlindungan data geolokasi | NEEDS REVIEW | app/Http/Controllers/AbsensiController.php:14, database/migrations/2026_01_01_000000_create_absensi_table.php:13 |
| C-GPS-08 | Pembatasan akses data lokasi | NEEDS REVIEW | app/Http/Controllers/AbsensiController.php:14, database/migrations/2026_01_01_000000_create_absensi_table.php:13 |
| C-CAM-01 | Penggunaan kamera langsung | NEEDS REVIEW | CAM-004 |
| C-CAM-02 | Integritas rekaman video | NOT TESTED | - |
| C-CAM-03 | Validasi metadata video | NOT TESTED | - |
| C-CAM-04 | Validasi waktu perekaman | NOT TESTED | - |
| C-CAM-05 | Perlindungan penyimpanan video | WARNING | CAM-003 |
| C-CAM-06 | Pembatasan akses rekaman | NOT TESTED | - |
| C-CAM-07 | Validasi format video | WARNING | CAM-002 |
| C-CAM-08 | Masa retensi | NEEDS REVIEW | CAM-001 |
| C-CAM-09 | Perlindungan data biometrik | NEEDS REVIEW | database/migrations/2026_01_01_000000_create_absensi_table.php:15 |
| C-CAM-10 | Deteksi manipulasi | NOT TESTED | - |
| C-ATT-01 | Validasi identitas pegawai | WARNING | ATT-003 |
| C-ATT-02 | Validasi waktu absensi | WARNING | ATT-004 |
| C-ATT-03 | Validasi absensi masuk dan pulang | NOT TESTED | - |
| C-ATT-04 | Pencegahan duplikasi absensi | NEEDS REVIEW | ATT-002 |
| C-ATT-05 | Integritas data kehadiran | NOT TESTED | - |
| C-ATT-06 | Validasi absensi di sisi server | NEEDS REVIEW | app/Http/Controllers/AbsensiController.php:4, app/Http/Controllers/RekamanController.php:4 |
| C-ATT-07 | Pengamanan perubahan data | NOT TESTED | - |
| C-ATT-08 | Pengamanan persetujuan atasan | NEEDS REVIEW | ATT-005 |
| C-ATT-09 | Audit trail perubahan absensi | NEEDS REVIEW | ATT-001 |
| C-ACC-01 | Hak akses Super Admin | NOT TESTED | - |
| C-ACC-02 | Hak akses Administrator | NOT TESTED | - |
| C-ACC-03 | Hak akses Kepala instansi | NOT TESTED | - |
| C-ACC-04 | Hak akses Atasan langsung | NOT TESTED | - |
| C-ACC-05 | Hak akses Pegawai | NEEDS REVIEW | app/Http/Controllers/AbsensiController.php:25, database/migrations/2026_01_01_000000_create_absensi_table.php:11 |
| C-ACC-06 | Hak akses Operator | NOT TESTED | - |
| C-ACC-07 | Pegawai hanya melihat datanya sendiri | NOT TESTED | - |
| C-ACC-08 | Atasan hanya melihat bawahannya | NOT TESTED | - |
| C-PRIV-01 | Perlindungan identitas pegawai | NEEDS REVIEW | public/login.php:3 |
| C-PRIV-02 | Perlindungan data lokasi | NEEDS REVIEW | app/Http/Controllers/AbsensiController.php:14, database/migrations/2026_01_01_000000_create_absensi_table.php:13 |
| C-PRIV-03 | Perlindungan video | NEEDS REVIEW | app/Http/Controllers/AbsensiController.php:16, app/Http/Controllers/RekamanController.php:6 |
| C-PRIV-04 | Perlindungan data biometrik | NEEDS REVIEW | PRIV-003 |
| C-PRIV-05 | Persetujuan dan dasar pemrosesan | NEEDS REVIEW | PRIV-001 |
| C-PRIV-06 | Kebijakan retensi | NOT TESTED | - |
| C-PRIV-07 | Penghapusan data | NOT TESTED | - |
| C-PRIV-08 | Pembatasan akses | NOT TESTED | - |
| C-PRIV-09 | Pencatatan akses data sensitif | NOT TESTED | - |

## 8. Distribusi Risiko

| Tingkat | Jumlah | Porsi |
|---|---|---|
| 1 Sangat Rendah | 5 | 16% |
| 2 Rendah | 4 | 12% |
| 3 Sedang | 17 | 53% |
| 4 Tinggi | 5 | 16% |
| 5 Kritis | 1 | 3% |

## 9. Daftar Temuan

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
| AUTH-001 | Sedang (12) | app/Http/Controllers/AbsensiController.php:35 | Data diambil dari ID tanpa pemeriksaan kepemilikan | P2 | NEEDS REVIEW |
| AUTH-002 | Sedang (12) | app/Http/Controllers/RekamanController.php:10 | Data diambil dari ID tanpa pemeriksaan kepemilikan | P2 | NEEDS REVIEW |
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
| GPS-003 | Rendah (6) | app/Http/Controllers/AbsensiController.php:14 | Validasi koordinat tanpa batas rentang | P3 | FAIL |
| GPS-004 | Rendah (6) | app/Http/Controllers/AbsensiController.php:15 | Validasi koordinat tanpa batas rentang | P3 | FAIL |
| PRIV-001 | Rendah (6) | (proyek) | Tidak ditemukan persetujuan atau kebijakan privasi | P3 | NEEDS REVIEW |
| SEC-007 | Rendah (6) | composer.json | Lock file dependency tidak ada | P3 | WARNING |
| SEC-001 | Sangat Rendah (4) | (proyek) | Header Content-Security-Policy tidak ditemukan di kode | P4 | NEEDS REVIEW |
| SEC-002 | Sangat Rendah (4) | (proyek) | Header X-Frame-Options / frame-ancestors tidak ditemukan di kode | P4 | NEEDS REVIEW |
| SEC-003 | Sangat Rendah (4) | (proyek) | Header Permissions-Policy tidak ditemukan di kode | P4 | NEEDS REVIEW |
| SEC-005 | Sangat Rendah (4) | (proyek) | Header X-Content-Type-Options tidak ditemukan di kode | P4 | NEEDS REVIEW |
| SEC-004 | Sangat Rendah (2) | (proyek) | Header Referrer-Policy tidak ditemukan di kode | P4 | NEEDS REVIEW |

## 10. Bukti Teknis dan Analisis Dampak

### DB-002 SQL Injection: input pengguna langsung di query

| Butir | Isi |
|---|---|
| Lokasi | public/login.php:3 |
| Modul / kontrol | database / C2-12 |
| Skor | 5 x 5 = 25 (Kritis) |
| Dasar penilaian | L5: sangat besar, input langsung tanpa pelindung terlihat; I5: penguasaan basis data, server, atau seluruh akun |
| Status | FAIL, sumber: analisis statis |
| Deskripsi | Nilai superglobal digabungkan ke string SQL. |
| Dampak | Penyerang dapat membaca, mengubah, atau menghapus isi basis data. |
| Rekomendasi | Gunakan prepared statement dengan parameter terikat. |
| Referensi | CWE-89, OWASP A05:2025 |

```text
$hasil = $db->query("SELECT * FROM pegawai WHERE nip = '" . $_POST['nip'] . "'");
```

### AUTH-004 Kata sandi di-hash dengan fungsi cepat (MD5/SHA)

| Butir | Isi |
|---|---|
| Lokasi | public/login.php:5 |
| Modul / kontrol | authentication / C2-05 |
| Skor | 4 x 4 = 16 (Tinggi) |
| Dasar penilaian | L4: besar, dapat dipicu pengguna biasa; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | FAIL, sumber: analisis statis |
| Deskripsi | Fungsi hash cepat dipakai untuk kata sandi. |
| Dampak | Kata sandi mudah dipulihkan bila tabel pengguna bocor. |
| Rekomendasi | Gunakan password_hash() atau Hash::make(). |
| Referensi | CWE-916, OWASP A04:2025 |

```text
if ($pegawai && $pegawai['password'] === md5($_POST['password'])) {
```

### GPS-002 Tidak ditemukan validasi area di sisi server

| Butir | Isi |
|---|---|
| Lokasi | (proyek) |
| Modul / kontrol | gps / C-GPS-03 |
| Skor | 4 x 4 = 16 (Tinggi) |
| Dasar penilaian | L4: besar, dapat dipicu pengguna biasa; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Tidak ada perhitungan polygon, radius, atau fungsi spasial pada kode server. |
| Dampak | Absensi dari luar lokasi dapat diterima. |
| Rekomendasi | Tambahkan pemeriksaan point-in-polygon di server. |
| Referensi | CWE-602, OWASP A06:2025 |

```text
Tidak ditemukan pada seluruh berkas yang dipindai
```

### GPS-005 Status di dalam area dipercaya dari klien

| Butir | Isi |
|---|---|
| Lokasi | app/Http/Controllers/AbsensiController.php:19 |
| Modul / kontrol | gps / C-GPS-03 |
| Skor | 4 x 4 = 16 (Tinggi) |
| Dasar penilaian | L4: besar, dapat dipicu pengguna biasa; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | WARNING, sumber: analisis statis |
| Deskripsi | Server menerima jarak atau status area hasil hitungan klien. |
| Dampak | Pegawai dapat memalsukan lokasi dengan mengubah permintaan. |
| Rekomendasi | Hitung ulang polygon atau jarak di server dari koordinat mentah. |
| Referensi | CWE-602, OWASP A06:2025 |

```text
if (!$request->input('is_inside')) {
```

### SEC-008 XSS: input pengguna dicetak tanpa escaping

| Butir | Isi |
|---|---|
| Lokasi | public/login.php:6 |
| Modul / kontrol | level-2 / C2-13 |
| Skor | 4 x 4 = 16 (Tinggi) |
| Dasar penilaian | L4: besar, dapat dipicu pengguna biasa; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | FAIL, sumber: analisis statis |
| Deskripsi | Nilai superglobal dicetak langsung ke HTML. |
| Dampak | Skrip berbahaya berjalan di peramban korban dan dapat mencuri sesi. |
| Rekomendasi | Bungkus dengan htmlspecialchars($v, ENT_QUOTES, 'UTF-8'). |
| Referensi | CWE-79, OWASP A05:2025 |

```text
echo 'Selamat datang ' . $_GET['nama'];
```

### ATT-003 Identitas pegawai diambil dari permintaan

| Butir | Isi |
|---|---|
| Lokasi | app/Http/Controllers/AbsensiController.php:25 |
| Modul / kontrol | attendance / C-ATT-01 |
| Skor | 3 x 5 = 15 (Tinggi) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I5: penguasaan basis data, server, atau seluruh akun |
| Status | WARNING, sumber: analisis statis |
| Deskripsi | ID pegawai berasal dari klien. Pada form admin ini wajar, pada absensi mandiri tidak. |
| Dampak | Pegawai dapat mengabsenkan orang lain. |
| Rekomendasi | Ambil ID dari sesi atau token, misalnya auth()-&gt;id(). |
| Referensi | CWE-639, OWASP A01:2025 |

```text
'pegawai_id' => $request->pegawai_id,
```

### API-001 Rute tulis API tanpa middleware autentikasi

| Butir | Isi |
|---|---|
| Lokasi | routes/api.php:6 |
| Modul / kontrol | api / C2-18 |
| Skor | 3 x 4 = 12 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | routes/api.php tidak menyebut middleware auth sama sekali. |
| Dampak | Pihak anonim dapat mengubah data. |
| Rekomendasi | Kelompokkan rute dengan middleware auth:sanctum atau setara. |
| Referensi | CWE-306, OWASP A01:2025 |

```text
Route::post('/absensi', [AbsensiController::class, 'store']);
```

### ATT-004 Waktu absensi diambil dari klien

| Butir | Isi |
|---|---|
| Lokasi | app/Http/Controllers/AbsensiController.php:26 |
| Modul / kontrol | attendance / C-ATT-02 |
| Skor | 3 x 4 = 12 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | WARNING, sumber: analisis statis |
| Deskripsi | Jam perangkat dapat diubah pengguna. |
| Dampak | Keterlambatan dapat disembunyikan dengan memundurkan jam perangkat. |
| Rekomendasi | Gunakan waktu server; waktu klien hanya sebagai pembanding. |
| Referensi | CWE-345, OWASP A06:2025 |

```text
'jam_masuk' => $request->input('jam_masuk'),
```

### ATT-005 Aksi persetujuan tanpa pemeriksaan atasan

| Butir | Isi |
|---|---|
| Lokasi | app/Http/Controllers/AbsensiController.php:33 |
| Modul / kontrol | attendance / C-ATT-08 |
| Skor | 3 x 4 = 12 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Tidak terlihat pemeriksaan role atau hubungan atasan di dekat fungsi ini. |
| Dampak | Pegawai dapat menyetujui pengajuannya sendiri. |
| Rekomendasi | Periksa hubungan atasan-bawahan lewat Policy. |
| Referensi | CWE-862, OWASP A01:2025 |

```text
public function setujui($id)
```

### AUTH-001 Data diambil dari ID tanpa pemeriksaan kepemilikan

| Butir | Isi |
|---|---|
| Lokasi | app/Http/Controllers/AbsensiController.php:35 |
| Modul / kontrol | authorization / C2-33 |
| Skor | 3 x 4 = 12 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Objek dicari dari ID permintaan dan berkas ini tidak memuat pemeriksaan otorisasi. |
| Dampak | Pengguna dapat membuka atau mengubah data milik orang lain (IDOR/BOLA). |
| Rekomendasi | Gunakan Policy ($this-&gt;authorize) atau batasi query pada relasi pengguna. |
| Referensi | CWE-639, OWASP A01:2025 |

```text
$koreksi = Koreksi::find($id);
```

### AUTH-002 Data diambil dari ID tanpa pemeriksaan kepemilikan

| Butir | Isi |
|---|---|
| Lokasi | app/Http/Controllers/RekamanController.php:10 |
| Modul / kontrol | authorization / C2-33 |
| Skor | 3 x 4 = 12 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Objek dicari dari ID permintaan dan berkas ini tidak memuat pemeriksaan otorisasi. |
| Dampak | Pengguna dapat membuka atau mengubah data milik orang lain (IDOR/BOLA). |
| Rekomendasi | Gunakan Policy ($this-&gt;authorize) atau batasi query pada relasi pengguna. |
| Referensi | CWE-639, OWASP A01:2025 |

```text
return response()->json(Absensi::findOrFail($id));
```

### AUTH-003 ID dari URL dipakai tanpa pemeriksaan sesi

| Butir | Isi |
|---|---|
| Lokasi | public/login.php:3 |
| Modul / kontrol | authorization / C2-33 |
| Skor | 3 x 4 = 12 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Berkas menerima ID dari klien tetapi tidak membaca sesi pengguna. |
| Dampak | Data milik pengguna lain dapat diakses dengan mengganti ID. |
| Rekomendasi | Periksa sesi dan cocokkan pemilik data pada query. |
| Referensi | CWE-639, OWASP A01:2025 |

```text
$hasil = $db->query("SELECT * FROM pegawai WHERE nip = '" . $_POST['nip'] . "'");
```

### CAM-003 Rekaman disimpan di penyimpanan publik

| Butir | Isi |
|---|---|
| Lokasi | app/Http/Controllers/AbsensiController.php:23 |
| Modul / kontrol | camera / C-CAM-05 |
| Skor | 3 x 4 = 12 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | WARNING, sumber: analisis statis |
| Deskripsi | Berkas foto atau video diletakkan di lokasi yang dapat dibuka lewat URL. |
| Dampak | Wajah dan rekaman pegawai dapat dilihat tanpa login. |
| Rekomendasi | Simpan di disk privat dan sajikan lewat rute berotorisasi. |
| Referensi | CWE-552, OWASP A01:2025 |

```text
$path = $berkas->storeAs('rekaman', $berkas->getClientOriginalName(), 'public');
```

### CAM-004 Foto atau video dapat dipilih dari galeri

| Butir | Isi |
|---|---|
| Lokasi | resources/views/absen.blade.php:2 |
| Modul / kontrol | camera / C-CAM-01 |
| Skor | 3 x 4 = 12 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Input berkas tidak menjamin rekaman berasal dari kamera langsung. |
| Dampak | Foto lama atau milik orang lain dapat dipakai untuk absensi. |
| Rekomendasi | Gunakan getUserMedia dengan challenge sekali pakai dari server. |
| Referensi | CWE-345, OWASP A06:2025 |

```text
<input type="file" name="foto" accept="image/*" capture="user">
```

### DB-001 Koneksi basis data memakai root tanpa kata sandi

| Butir | Isi |
|---|---|
| Lokasi | public/login.php:2 |
| Modul / kontrol | database / C2-26 |
| Skor | 3 x 4 = 12 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | WARNING, sumber: analisis statis |
| Deskripsi | Bawaan XAMPP dipakai di kode aplikasi. |
| Dampak | Kompromi aplikasi berarti kompromi seluruh basis data. |
| Rekomendasi | Buat akun basis data khusus dengan hak minimum. |
| Referensi | CWE-258, OWASP A02:2025 |

```text
$db = new mysqli('****', 'root', ''****'absensi');
```

### PRIV-003 Kolom biometrik kemungkinan tanpa enkripsi

| Butir | Isi |
|---|---|
| Lokasi | database/migrations/2026_01_01_000000_create_absensi_table.php:15 |
| Modul / kontrol | privacy / C-PRIV-04 |
| Skor | 3 x 4 = 12 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Templat wajah atau sidik jari disimpan pada kolom biasa. Periksa apakah model memakai cast encrypted. |
| Dampak | Data biometrik tidak dapat diganti bila bocor. |
| Rekomendasi | Gunakan cast encrypted atau enkripsi tingkat aplikasi. |
| Referensi | CWE-312, OWASP A04:2025 |

```text
$table->text('face_descriptor')->nullable();
```

### SEC-006 Nama berkas asli dipakai saat unggah

| Butir | Isi |
|---|---|
| Lokasi | app/Http/Controllers/AbsensiController.php:23 |
| Modul / kontrol | level-2 / C2-15 |
| Skor | 3 x 4 = 12 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I4: data pribadi, akun, atau integritas proses terpengaruh |
| Status | WARNING, sumber: analisis statis |
| Deskripsi | Nama atau ekstensi dari klien menentukan nama simpan. |
| Dampak | Skrip berbahaya terunggah dan dapat dijalankan, atau berkas lain tertimpa. |
| Rekomendasi | Buat nama acak di server dan turunkan ekstensi dari MIME hasil pemeriksaan. |
| Referensi | CWE-434, OWASP A06:2025 |

```text
$path = $berkas->storeAs('rekaman', $berkas->getClientOriginalName(), 'public');
```

### ATT-001 Tidak ditemukan audit trail perubahan absensi

| Butir | Isi |
|---|---|
| Lokasi | (proyek) |
| Modul / kontrol | attendance / C-ATT-09 |
| Skor | 3 x 3 = 9 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I3: sebagian data atau fungsi terpengaruh |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Tidak ada pencatatan siapa mengubah data kehadiran. |
| Dampak | Manipulasi data tidak dapat ditelusuri. |
| Rekomendasi | Catat pelaku, waktu, nilai lama, dan nilai baru pada setiap perubahan. |
| Referensi | CWE-778, OWASP A09:2025 |

```text
Tidak ditemukan pada seluruh berkas yang dipindai
```

### ATT-002 Tidak ditemukan pencegahan absensi ganda

| Butir | Isi |
|---|---|
| Lokasi | (proyek) |
| Modul / kontrol | attendance / C-ATT-04 |
| Skor | 3 x 3 = 9 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I3: sebagian data atau fungsi terpengaruh |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Tidak ada unique index, firstOrCreate, atau pemeriksaan tanggal. |
| Dampak | Satu pegawai dapat memiliki beberapa catatan pada hari yang sama. |
| Rekomendasi | Tambahkan unique index (pegawai, tanggal, jenis) pada basis data. |
| Referensi | CWE-837, OWASP A06:2025 |

```text
Tidak ditemukan pada seluruh berkas yang dipindai
```

### CAM-001 Tidak ditemukan pengelolaan masa retensi rekaman

| Butir | Isi |
|---|---|
| Lokasi | (proyek) |
| Modul / kontrol | camera / C-CAM-08 |
| Skor | 3 x 3 = 9 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I3: sebagian data atau fungsi terpengaruh |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Tidak ada penjadwalan hapus atau pembersihan rekaman. |
| Dampak | Data biometrik menumpuk tanpa batas waktu. |
| Rekomendasi | Tetapkan masa simpan dan jadwalkan penghapusan otomatis. |
| Referensi | CWE-459, OWASP A06:2025 |

```text
Tidak ditemukan pada seluruh berkas yang dipindai
```

### CAM-002 Validasi berkas kamera tidak membatasi jenis

| Butir | Isi |
|---|---|
| Lokasi | app/Http/Controllers/AbsensiController.php:16 |
| Modul / kontrol | camera / C-CAM-07 |
| Skor | 3 x 3 = 9 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I3: sebagian data atau fungsi terpengaruh |
| Status | WARNING, sumber: analisis statis |
| Deskripsi | Aturan validasi tidak memuat mimes atau mimetypes. |
| Dampak | Jenis berkas sembarang diterima. |
| Rekomendasi | Tambahkan mimetypes dan max pada aturan validasi. |
| Referensi | CWE-434, OWASP A06:2025 |

```text
'video' => 'required|file',
```

### GPS-001 Akurasi GPS tidak diperiksa di server

| Butir | Isi |
|---|---|
| Lokasi | (proyek) |
| Modul / kontrol | gps / C-GPS-04 |
| Skor | 3 x 3 = 9 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I3: sebagian data atau fungsi terpengaruh |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Nilai accuracy tidak ditemukan pada kode server. |
| Dampak | Lokasi berakurasi buruk atau tiruan diterima tanpa peringatan. |
| Rekomendasi | Simpan accuracy, tolak atau tandai bila melewati ambang. |
| Referensi | CWE-345, OWASP A06:2025 |

```text
Tidak ditemukan pada seluruh berkas yang dipindai
```

### PRIV-002 Data sensitif ditulis ke log

| Butir | Isi |
|---|---|
| Lokasi | app/Http/Controllers/AbsensiController.php:18 |
| Modul / kontrol | privacy / C1-14 |
| Skor | 3 x 3 = 9 (Sedang) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I3: sebagian data atau fungsi terpengaruh |
| Status | WARNING, sumber: analisis statis |
| Deskripsi | Pernyataan log memuat kredensial, lokasi, atau data biometrik. |
| Dampak | Data pribadi tersimpan di log yang aksesnya lebih longgar. |
| Rekomendasi | Catat pengenal internal saja, bukan nilainya. |
| Referensi | CWE-532, OWASP A09:2025 |

```text
Log::info('absensi', $request->all());
```

### GPS-003 Validasi koordinat tanpa batas rentang

| Butir | Isi |
|---|---|
| Lokasi | app/Http/Controllers/AbsensiController.php:14 |
| Modul / kontrol | gps / C-GPS-01 |
| Skor | 3 x 2 = 6 (Rendah) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I2: membantu serangan lain, tanpa akses data |
| Status | FAIL, sumber: analisis statis |
| Deskripsi | Aturan validasi tidak membatasi lintang -90..90 dan bujur -180..180. |
| Dampak | Koordinat mustahil tersimpan dan merusak perhitungan jarak. |
| Rekomendasi | Tambahkan between:-90,90 dan between:-180,180. |
| Referensi | CWE-20, OWASP A06:2025 |

```text
'latitude' => 'required|numeric',
```

### GPS-004 Validasi koordinat tanpa batas rentang

| Butir | Isi |
|---|---|
| Lokasi | app/Http/Controllers/AbsensiController.php:15 |
| Modul / kontrol | gps / C-GPS-01 |
| Skor | 3 x 2 = 6 (Rendah) |
| Dasar penilaian | L3: mungkin, bergantung pada asal data atau konteks; I2: membantu serangan lain, tanpa akses data |
| Status | FAIL, sumber: analisis statis |
| Deskripsi | Aturan validasi tidak membatasi lintang -90..90 dan bujur -180..180. |
| Dampak | Koordinat mustahil tersimpan dan merusak perhitungan jarak. |
| Rekomendasi | Tambahkan between:-90,90 dan between:-180,180. |
| Referensi | CWE-20, OWASP A06:2025 |

```text
'longitude' => 'required|numeric',
```

### PRIV-001 Tidak ditemukan persetujuan atau kebijakan privasi

| Butir | Isi |
|---|---|
| Lokasi | (proyek) |
| Modul / kontrol | privacy / C-PRIV-05 |
| Skor | 2 x 3 = 6 (Rendah) |
| Dasar penilaian | L2: kecil, perlu akses atau kesalahan lain lebih dulu; I3: sebagian data atau fungsi terpengaruh |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Tidak ada teks kebijakan privasi atau pencatatan persetujuan. |
| Dampak | Dasar pemrosesan data pribadi sulit dibuktikan. |
| Rekomendasi | Sediakan kebijakan privasi dan catat persetujuan beserta versinya. |
| Referensi | CWE-359, OWASP A06:2025, UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi |

```text
Tidak ditemukan pada seluruh berkas yang dipindai
```

### SEC-007 Lock file dependency tidak ada

| Butir | Isi |
|---|---|
| Lokasi | composer.json |
| Modul / kontrol | level-2 / C2-25 |
| Skor | 2 x 3 = 6 (Rendah) |
| Dasar penilaian | L2: kecil, perlu akses atau kesalahan lain lebih dulu; I3: sebagian data atau fungsi terpengaruh |
| Status | WARNING, sumber: analisis statis |
| Deskripsi | Versi paket tidak terkunci. |
| Dampak | Versi berbeda atau bermasalah dapat terpasang tanpa disadari. |
| Rekomendasi | Commit lock file, lalu jalankan composer audit atau npm audit. |
| Referensi | CWE-1104, OWASP A03:2025 |

```text
tidak ada composer.lock
```

### SEC-001 Header Content-Security-Policy tidak ditemukan di kode

| Butir | Isi |
|---|---|
| Lokasi | (proyek) |
| Modul / kontrol | level-1 / C1-02 |
| Skor | 2 x 2 = 4 (Sangat Rendah) |
| Dasar penilaian | L2: kecil, perlu akses atau kesalahan lain lebih dulu; I2: membantu serangan lain, tanpa akses data |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Header mungkin dipasang di server web. Pastikan lewat SECURITY DYNAMIC pada target yang diizinkan. |
| Dampak | Lapisan pertahanan terhadap XSS berkurang. |
| Rekomendasi | Tetapkan Content-Security-Policy pada middleware atau server web. |
| Referensi | CWE-693, OWASP A02:2025 |

```text
Tidak ditemukan pada seluruh berkas yang dipindai
```

### SEC-002 Header X-Frame-Options / frame-ancestors tidak ditemukan di kode

| Butir | Isi |
|---|---|
| Lokasi | (proyek) |
| Modul / kontrol | level-1 / C1-01 |
| Skor | 2 x 2 = 4 (Sangat Rendah) |
| Dasar penilaian | L2: kecil, perlu akses atau kesalahan lain lebih dulu; I2: membantu serangan lain, tanpa akses data |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Header mungkin dipasang di server web. Pastikan lewat SECURITY DYNAMIC pada target yang diizinkan. |
| Dampak | Halaman dapat dibingkai untuk clickjacking. |
| Rekomendasi | Tetapkan X-Frame-Options / frame-ancestors pada middleware atau server web. |
| Referensi | CWE-1021, OWASP A02:2025 |

```text
Tidak ditemukan pada seluruh berkas yang dipindai
```

### SEC-003 Header Permissions-Policy tidak ditemukan di kode

| Butir | Isi |
|---|---|
| Lokasi | (proyek) |
| Modul / kontrol | level-1 / C1-05 |
| Skor | 2 x 2 = 4 (Sangat Rendah) |
| Dasar penilaian | L2: kecil, perlu akses atau kesalahan lain lebih dulu; I2: membantu serangan lain, tanpa akses data |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Header mungkin dipasang di server web. Pastikan lewat SECURITY DYNAMIC pada target yang diizinkan. |
| Dampak | Akses kamera dan lokasi tidak dibatasi pada asal sendiri. |
| Rekomendasi | Tetapkan Permissions-Policy pada middleware atau server web. |
| Referensi | CWE-693, OWASP A02:2025 |

```text
Tidak ditemukan pada seluruh berkas yang dipindai
```

### SEC-005 Header X-Content-Type-Options tidak ditemukan di kode

| Butir | Isi |
|---|---|
| Lokasi | (proyek) |
| Modul / kontrol | level-1 / C1-03 |
| Skor | 2 x 2 = 4 (Sangat Rendah) |
| Dasar penilaian | L2: kecil, perlu akses atau kesalahan lain lebih dulu; I2: membantu serangan lain, tanpa akses data |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Header mungkin dipasang di server web. Pastikan lewat SECURITY DYNAMIC pada target yang diizinkan. |
| Dampak | Peramban dapat menebak jenis berkas secara keliru. |
| Rekomendasi | Tetapkan X-Content-Type-Options pada middleware atau server web. |
| Referensi | CWE-693, OWASP A02:2025 |

```text
Tidak ditemukan pada seluruh berkas yang dipindai
```

### SEC-004 Header Referrer-Policy tidak ditemukan di kode

| Butir | Isi |
|---|---|
| Lokasi | (proyek) |
| Modul / kontrol | level-1 / C1-04 |
| Skor | 2 x 1 = 2 (Sangat Rendah) |
| Dasar penilaian | L2: kecil, perlu akses atau kesalahan lain lebih dulu; I1: informasi teknis kecil |
| Status | NEEDS REVIEW, sumber: analisis statis |
| Deskripsi | Header mungkin dipasang di server web. Pastikan lewat SECURITY DYNAMIC pada target yang diizinkan. |
| Dampak | URL internal dapat terkirim ke situs lain. |
| Rekomendasi | Tetapkan Referrer-Policy pada middleware atau server web. |
| Referensi | CWE-200, OWASP A02:2025 |

```text
Tidak ditemukan pada seluruh berkas yang dipindai
```

## 11. Rekomendasi Perbaikan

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
11. Periksa sesi dan cocokkan pemilik data pada query. (AUTH-003)
12. Simpan di disk privat dan sajikan lewat rute berotorisasi. (CAM-003)
13. Gunakan getUserMedia dengan challenge sekali pakai dari server. (CAM-004)
14. Buat akun basis data khusus dengan hak minimum. (DB-001)
15. Gunakan cast encrypted atau enkripsi tingkat aplikasi. (PRIV-003)
16. Buat nama acak di server dan turunkan ekstensi dari MIME hasil pemeriksaan. (SEC-006)
17. Catat pelaku, waktu, nilai lama, dan nilai baru pada setiap perubahan. (ATT-001)
18. Tambahkan unique index (pegawai, tanggal, jenis) pada basis data. (ATT-002)
19. Tetapkan masa simpan dan jadwalkan penghapusan otomatis. (CAM-001)
20. Tambahkan mimetypes dan max pada aturan validasi. (CAM-002)
21. Simpan accuracy, tolak atau tandai bila melewati ambang. (GPS-001)
22. Catat pengenal internal saja, bukan nilainya. (PRIV-002)
23. Tambahkan between:-90,90 dan between:-180,180. (GPS-003, GPS-004)
24. Sediakan kebijakan privasi dan catat persetujuan beserta versinya. (PRIV-001)
25. Commit lock file, lalu jalankan composer audit atau npm audit. (SEC-007)
26. Tetapkan Content-Security-Policy pada middleware atau server web. (SEC-001)
27. Tetapkan X-Frame-Options / frame-ancestors pada middleware atau server web. (SEC-002)
28. Tetapkan Permissions-Policy pada middleware atau server web. (SEC-003)
29. Tetapkan X-Content-Type-Options pada middleware atau server web. (SEC-005)
30. Tetapkan Referrer-Policy pada middleware atau server web. (SEC-004)

## 12. Prioritas Mitigasi

| Prioritas | Temuan |
|---|---|
| P0 | DB-002 |
| P1 | AUTH-004, GPS-002, GPS-005, SEC-008, ATT-003 |
| P2 | API-001, ATT-004, ATT-005, AUTH-001, AUTH-002, AUTH-003, CAM-003, CAM-004, DB-001, PRIV-003, SEC-006, ATT-001, ATT-002, CAM-001, CAM-002, GPS-001, PRIV-002 |
| P3 | GPS-003, GPS-004, PRIV-001, SEC-007 |
| P4 | SEC-001, SEC-002, SEC-003, SEC-005, SEC-004 |

## 13. Hasil Pemeriksaan Ulang

Ini audit pertama, sehingga belum ada pembanding.

## 14. Keterbatasan Audit

- Analisis statis tidak membuktikan bahwa kelemahan dapat dieksploitasi, dan tidak adanya temuan bukan bukti aplikasi aman.
- 59 kontrol belum diuji dan 25 kontrol memerlukan tinjauan konteks.
- Tidak ada pengujian dinamis yang dijalankan.
- Kerentanan versi dependency belum diperiksa terhadap basis data advisory.

## 15. Kesimpulan

Perbaikan sebaiknya dimulai dari DB-002 (SQL Injection: input pengguna langsung di query, Kritis). Jalankan SECURITY RECHECK setelah perbaikan untuk memperbarui status.
