# Laravel

1. **Lingkungan.** `APP_ENV=production`, `APP_DEBUG=false`, `APP_KEY` unik per server, `.env` di luar Git.
2. **Webroot.** Pada XAMPP, `http://localhost/proyek/public` berarti folder induk ikut terlayani. Pakai VirtualHost dengan DocumentRoot ke `public`.
3. **Query.** `DB::raw`, `whereRaw`, `orderByRaw`: lihat apakah argumen binding terpisah dipakai.
4. **Mass assignment.** `$request->all()` aman hanya bila `$fillable` tidak memuat kolom sensitif. `$request->validated()` lebih baik.
5. **Blade.** `{!! !!}` untuk HTML hasil Markdown internal dapat diterima. Untuk input pengguna tidak.
6. **Otorisasi.** Policy, Gate, `can:` pada rute, atau `authorize()` di FormRequest. FormRequest dengan `return true` bukan otorisasi.
7. **CSRF.** Pengecualian hanya untuk webhook bertanda tangan.
8. **Sesi.** `SESSION_SECURE_COOKIE=true` pada HTTPS.
9. **Berkas.** `store(..., 'local')` untuk data pribadi, `hashName()` untuk nama.
10. **Antarmuka bantu.** Telescope, Horizon, Debugbar, dan log viewer tidak terbuka di produksi.

Struktur rute dan middleware berbeda antara Laravel 10 ke bawah (`app/Http/Kernel.php`) dan 11 ke atas (`bootstrap/app.php`).
