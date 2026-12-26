# Autentikasi

1. **Hash.** Terima `password_hash`, bcrypt, Argon2, atau hasher bawaan framework. MD5 untuk checksum berkas bukan temuan.
2. **Login.** Cari pembatasan per akun dan per IP. Pesan galat harus sama untuk akun yang ada dan tidak ada.
3. **Sesi.** ID diperbarui setelah login, sesi dihapus di server saat logout, dan ada masa berlaku. Laravel `Auth::attempt` perlu diikuti `$request->session()->regenerate()`.
4. **Reset kata sandi.** Token acak, sekali pakai, kedaluwarsa, dan tidak tampil di log.
5. **Token API dan JWT.** Algoritme ditetapkan, ada `exp`, dan token dapat dicabut.
6. **Akun awal.** Seeder tidak menanam kata sandi tetap untuk server.
7. **Siklus hidup.** Pegawai nonaktif langsung kehilangan sesi dan token.

Skor acuan: MD5 pada tabel pengguna L4xI4. Tanpa pembatasan login L3xI3, naik menjadi L4 bila aplikasi dapat dijangkau internet.
