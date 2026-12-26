# Keamanan basis data

1. **Query.** Nilai diikat sebagai parameter. Nama kolom, arah urut, dan LIMIT tidak dapat diikat, sehingga perlu daftar putih atau konversi integer.
2. **SQL Injection tingkat kedua.** Nilai dari basis data yang dirakit ulang ke query tetap berisiko.
3. **Akun.** `root` tanpa kata sandi wajar di XAMPP lokal. Pada server nilainya menjadi L3xI5.
4. **Hak akses.** Aplikasi cukup SELECT, INSERT, UPDATE, DELETE. Migrasi memakai akun lain.
5. **Jangkauan.** Port 3306 atau 5432 tidak terbuka ke jaringan luar, phpMyAdmin dibatasi `Require local`.
6. **Dump.** Berkas `.sql` berisi skema saja berbeda dari dump berisi data pengguna. Lihat beberapa baris awal tanpa menyalin isinya.
7. **Integritas.** Foreign key, unique index, dan transaksi pada proses yang mengubah beberapa tabel.
8. **Cadangan.** Terenkripsi, di luar webroot, dan pernah diuji pemulihannya.
