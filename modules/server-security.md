# Server, Apache, dan XAMPP

XAMPP ditujukan untuk pengembangan. Temuan bernilai rendah di laptop menjadi serius bila komputer yang sama melayani jaringan kantor. Tanyakan pemakaiannya sebelum menetapkan likelihood.

1. **phpMyAdmin.** `httpd-xampp.conf` memakai `Require local`.
2. **MySQL.** `root` memiliki kata sandi, `bind-address=127.0.0.1`.
3. **PHP.** `display_errors=Off`, `expose_php=Off`, `allow_url_include=Off`.
4. **Apache.** `ServerTokens Prod`, `Options -Indexes`, DocumentRoot ke `public`.
5. **Berkas tersembunyi.** Tolak akses berawalan titik:

```apache
<FilesMatch "^\.">
    Require all denied
</FilesMatch>
```

   Aturan ini tidak mencakup folder `.git`. Tambahkan `RedirectMatch 404 /\.git`.
6. **HTTPS.** Kamera dan geolokasi di peramban memerlukan HTTPS, kecuali di localhost.

Berkas konfigurasi XAMPP berada di luar folder proyek. Audit folder `C:\xampp\apache\conf` secara terpisah bila pengguna mengizinkan.
