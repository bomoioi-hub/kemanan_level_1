# Keamanan API

Acuan: OWASP API Security Top 10 2023.

1. **Autentikasi.** Rute tulis berada di dalam grup `auth`. Rute publik yang sah: login, registrasi, dan webhook bertanda tangan.
2. **Otorisasi objek (API1:2023).** Lihat `authorization.md`.
3. **Otorisasi properti (API3:2023).** Respons tidak memuat kolom berlebih seperti hash atau deskriptor wajah. Request tidak dapat mengisi kolom seperti `role`.
4. **Pembatasan laju (API4:2023).** Login, unggah video, dan ekspor perlu batas laju, ukuran, dan jumlah halaman.
5. **CORS.** `*` tanpa kredensial pada API publik baca-saja dapat diterima. Bersama kredensial atau pantulan Origin, nilai minimal L3xI4.
6. **Token.** Tidak ditempatkan di URL, memiliki masa berlaku, dan dapat dicabut.
7. **Galat.** Status tepat dan pesan umum.

Middleware kadang dipasang di `bootstrap/app.php` atau RouteServiceProvider. Periksa sebelum menyatakan rute tanpa autentikasi.
