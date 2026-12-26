# Keamanan kamera dan video

| Kontrol | Pemeriksaan |
|---|---|
| C-CAM-01 | `getUserMedia` dipakai. Input berkas dari galeri tidak menjadi jalan alternatif |
| C-CAM-02 | Hash dihitung server saat diterima dan disimpan bersama catatan |
| C-CAM-03 | Durasi, resolusi, dan codec dibaca server, misalnya dengan ffprobe |
| C-CAM-04 | Challenge acak dari server, sekali pakai, berlaku singkat |
| C-CAM-05 | Disk privat. `storage:link` membuat disk `public` terbuka tanpa login |
| C-CAM-06 | Rekaman disajikan lewat rute berotorisasi atau URL bertanda tangan yang singkat |
| C-CAM-07 | MIME berdasarkan isi, daftar putih, dan batas ukuran |
| C-CAM-08 | Penghapusan terjadwal mencakup berkas, bukan hanya baris basis data |
| C-CAM-09 | Templat wajah terenkripsi dan tidak ikut dalam respons API |
| C-CAM-10 | Liveness diputuskan server. Nilai `liveness=true` dari klien tidak berarti |

Peramban tidak dapat membuktikan bahwa kamera asli yang dipakai, karena kamera virtual memungkinkan. Sebutkan sebagai keterbatasan.

Rekaman wajah pegawai yang terbuka lewat URL: L4xI4 bila nama berkas dapat ditebak, L3xI4 bila acak.
