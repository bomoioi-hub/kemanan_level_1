# Keamanan absensi

| Kontrol | Pemeriksaan |
|---|---|
| C-ATT-01 | ID pegawai dari sesi atau token. ID dari request hanya sah pada form admin berotorisasi |
| C-ATT-02 | Waktu server dan zona waktu instansi yang dipakai |
| C-ATT-03 | Pulang memerlukan catatan masuk pada hari atau shift yang sama, termasuk shift malam |
| C-ATT-04 | Unique index di basis data. Pemeriksaan di kode saja kalah oleh klik ganda |
| C-ATT-05 | Transaksi menyatukan catatan, lokasi, dan rekaman |
| C-ATT-06 | Semua syarat diperiksa ulang di server |
| C-ATT-07 | Koreksi melalui pengajuan. Data asli tidak ditimpa |
| C-ATT-08 | Penyetuju adalah atasan sah, bukan pengaju, dan status akhir tidak dapat diubah lagi |
| C-ATT-09 | Pelaku, waktu, nilai lama, nilai baru, dan alasan tercatat |

Role dan batas akses (C-ACC) ada di `authorization.md`. Skenario yang wajib ditelusuri di kode:

1. Pegawai A mengirim `pegawai_id` milik B.
2. Pegawai menyetujui koreksinya sendiri.
3. Dua permintaan absen masuk tiba bersamaan.
4. Permintaan lama dikirim ulang dengan rekaman yang sama.
