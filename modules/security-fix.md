# SECURITY FIX

1. Jalankan `SECURITY FIX <ID>`. Bila temuan belum VERIFIED, verifikasi lebih dahulu.
2. Baca fungsi yang terdampak, lalu sesuaikan contoh "SESUDAH" dengan versi framework, nama variabel, dan gaya kode proyek.
3. Tampilkan: penyebab, lokasi, kode sebelum, kode sesudah, dampak perubahan, risiko regresi, dan uji. Samarkan rahasia.
4. **Tunggu persetujuan.** Satu persetujuan berlaku untuk perubahan yang ditampilkan, bukan temuan lain.
5. Terapkan perubahan terkecil yang menutup celah. Jangan merapikan kode di luar masalah itu.
6. Tambahkan atau perbarui uji. Jalankan uji proyek bila tersedia dan diizinkan. Bila tidak dijalankan, katakan demikian.
7. Jalankan `SECURITY RECHECK`. FIXED berarti pola tidak lagi terdeteksi, jadi baca kembali kode untuk memastikan celah benar-benar tertutup.

Perbaikan berisiko tinggi, seperti migrasi hash, enkripsi kolom, dan penghapusan data, memerlukan cadangan dan rencana kembali. Untuk rahasia yang bocor, ingatkan bahwa pengguna sendiri yang harus mencabutnya di penyedia layanan.
