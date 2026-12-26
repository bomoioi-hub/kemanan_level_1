# Panduan pengguna

## Menjalankan audit

Tulis perintah di asisten AI, atau jalankan `python scripts/audit.py <PERINTAH> --path <proyek>`.

| Perintah | Fungsi |
|---|---|
| `AUDIT SECURITY` | Level 1 dan 2 serta modul relevan |
| `AUDIT LEVEL 1`, `AUDIT LEVEL 2`, `AUDIT LEVEL 1-2` | Menurut tingkat pemeriksaan |
| `AUDIT FULL` | Semua modul, semua berkas dibaca ulang |
| `AUDIT GPS`, `CAMERA`, `ATTENDANCE` | Modul absensi |
| `AUDIT API`, `DATABASE`, `AUTH`, `PRIVACY` | Topik tertentu |
| `AUDIT LARAVEL`, `AUDIT XAMPP` | Teknologi tertentu |
| `AUDIT CHANGES` | Berkas yang berubah. `--since main` membandingkan dengan branch |
| `SECURITY REPORT`, `SECURITY REPORT FULL` | Membuat laporan |
| `SECURITY REVIEW GPS` | Kontrol yang perlu ditinjau beserta penunjuk baris |
| `SECURITY FIX DB-001` | Rincian perbaikan |
| `SECURITY RECHECK` | Periksa ulang |
| `SECURITY STATUS`, `SECURITY HELP` | Ringkasan dan bantuan |
| `SECURITY CLEAR --yes` | Hapus riwayat audit |

Level 1 dan 2 adalah kedalaman pemeriksaan. Temuan berisiko lebih tinggi tetap dilaporkan.

## Mode

| Mode | Keluaran | Pemakaian |
|---|---|---|
| `eco` (bawaan) | 15 jenis temuan, 3 rekomendasi | Harian |
| `standard` | 60 jenis temuan, 8 rekomendasi | Sebelum rilis |
| `deep` | Semua temuan, semua berkas dibaca ulang | Audit berkala |

Temuan Tinggi dan Kritis selalu tampil pada semua mode. Temuan yang tidak muat disebutkan jumlahnya dan tersimpan lengkap di `.audit/findings.json`.

## Membaca hasil

`GPS-005 | Tinggi 16 | AbsensiController.php:19 | ... | P1 | WARNING` berarti skor 16 dari Likelihood 4 x Impact 4, dan perlu dikerjakan setelah P0.

| Status | Arti |
|---|---|
| FAIL | Pola kuat terdeteksi |
| WARNING | Kemungkinan besar masalah, konteks perlu dilihat |
| NEEDS REVIEW | Petunjuk lemah, wajib dibaca |
| VERIFIED | Kelemahan telah dikonfirmasi melalui tinjauan atau pengujian |
| FIXED | Pola tidak lagi terdeteksi |
| PASS | Kontrol diperiksa dan tidak bermasalah |
| NOT TESTED | Belum diperiksa |
| NOT APPLICABLE | Tidak berlaku, atau alarm palsu beserta alasannya |

`Audit Partial` berarti masih ada kontrol yang belum dinilai. Itu wajar pada audit otomatis.

## Memperbaiki temuan

1. `SECURITY FIX DB-001` menampilkan penyebab, contoh kode, risiko regresi, dan uji.
2. Script tidak pernah mengubah kode. Asisten AI boleh menerapkannya setelah Anda setuju.
3. `SECURITY RECHECK` memperbarui status.

Bila temuan ternyata alarm palsu:

```text
SECURITY MARK SEC-004 NOT APPLICABLE --note "Nilai berasal dari enum internal"
```

Keputusan ini bertahan pada audit berikutnya selama barisnya tidak berubah.

## Laporan

```text
SECURITY REPORT FULL --format md,html,docx,pdf,json,dashboard
```

Berkas tersimpan di `.audit/reports/`. Buka `dashboard.html` langsung di peramban. Folder `.audit` memiliki `.gitignore` sendiri sehingga tidak ikut ter-push. Kredensial dan data pribadi yang dikenali disamarkan, tetapi periksa kembali laporan sebelum membagikannya.

## Laravel

Audit folder akar proyek, yaitu yang memuat `artisan`. Pastikan `.env` ada di `.gitignore`.

## XAMPP

```text
python scripts/audit.py AUDIT SECURITY --path C:\xampp\htdocs\proyek
python scripts/audit.py AUDIT XAMPP --path C:\xampp\apache\conf
```

Perintah kedua memeriksa konfigurasi Apache, termasuk pembatasan phpMyAdmin.

## Aplikasi absensi GPS dan kamera

Modul GPS, kamera, dan absensi aktif otomatis bila polanya ditemukan di kode. Urutan yang disarankan:

1. `AUDIT SECURITY`
2. `SECURITY REVIEW GPS`, `SECURITY REVIEW CAMERA`, `SECURITY REVIEW ATTENDANCE`
3. `AUDIT PRIVACY`
4. Uji manual dengan akun sintetis: pegawai A mencoba data B, absen ganda, dan persetujuan sendiri

## Pemindai pihak ketiga

`SECURITY TOOLS` menampilkan alat yang terpasang. Menjalankannya memerlukan izin:

```text
python scripts/audit.py SECURITY TOOLS composer npm --allow-tools --path <proyek>
```

Composer Audit, npm audit, dan pip-audit mengirim daftar nama paket ke layanan advisory. Semgrep, Trivy, OSV-Scanner, PHPStan, dan ZAP hanya dideteksi. Jalankan sendiri, lalu catat hasil penting dengan `SECURITY ADD`.

## Pengujian header pada server berjalan

```text
python scripts/audit.py SECURITY DYNAMIC http://localhost/proyek/public --authorized --path <proyek>
```

Pengujian ini mengirim satu permintaan GET dan membaca header. Host selain localhost harus didaftarkan pada `dynamic_allowed_hosts`.

## Konfigurasi

Salin `config/audit-config.json`, ubah nilainya, lalu pakai `--config berkas.json`. Kebijakan skor ada di `config/risk-policy.json`. Folder dapat dikecualikan dengan `--exclude "legacy/*"` dan pengecualian itu tercatat di laporan.

## CI

`--fail-on high` memberi kode keluar 1 bila ada temuan Tinggi atau Kritis. Kode 2 berarti kesalahan perintah.
