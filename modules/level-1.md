# Level 1: konfigurasi dasar

Level menunjukkan kedalaman pemeriksaan, bukan tingkat risiko. Temuan di sini tetap dapat bernilai Tinggi.

| Kontrol | Yang dinilai | Bukan temuan bila |
|---|---|---|
| C1-01..05 header | Header pada middleware, `.htaccess`, atau server | Dipasang di Nginx, Apache, atau CDN di luar repositori. Konfirmasi lewat `SECURITY DYNAMIC` |
| C1-06..08 versi dan info teknis | ServerTokens, X-Powered-By, phpinfo | Hanya ada pada skrip lokal yang tidak ikut rilis |
| C1-09 pesan galat | getMessage, mysqli_error ke klien | Pesan validasi buatan sendiri, atau cabang khusus mode debug |
| C1-10 debug | APP_DEBUG, DEBUG | `.env` lokal pengembang yang tidak ikut Git. Turunkan likelihood, jangan hapus |
| C1-11 cache | Halaman berisi data pribadi tanpa `no-store` | Aset statis |
| C1-12 cookie | HttpOnly, Secure, SameSite | `XSRF-TOKEN` Laravel memang terbaca JavaScript |
| C1-14 logging | LOG_LEVEL, isi log | Hanya mencatat ID internal |
| C1-16 direktori publik | DocumentRoot ke `public/`, dump dan cadangan | Folder berada di luar webroot |
| C1-19 dokumentasi | Kredensial di README | Nilai contoh yang jelas palsu |

CSP yang tidak ada adalah pengerasan, bukan kerentanan. Naikkan prioritasnya hanya bila ada temuan XSS yang terverifikasi.
