# Level 2: mekanisme keamanan aplikasi

Tanyakan tiga hal untuk setiap temuan: dari mana nilainya berasal, pelindung apa yang dilewati, dan apa akibatnya.

- **Injeksi (C2-10..13).** Skor 25 berarti script melihat input permintaan pada fungsi yang sama. Skor 10 berarti asal variabel belum terlihat: telusuri pemanggilnya. Bila berasal dari konstanta, enum, atau daftar putih, tandai NOT APPLICABLE. `real_escape_string` tanpa tanda kutip di query tetap rentan.
- **XSS.** `htmlspecialchars` tidak cukup di dalam atribut `onclick`, URL, atau blok `<script>`.
- **CSRF (C2-14).** Form GET dan API bertoken Bearer tidak memerlukan token CSRF. Token yang ada di form tetapi tidak diperiksa server tetap kelemahan.
- **Unggahan (C2-15..17).** Periksa jenis berdasarkan isi, nama acak, batas ukuran, dan lokasi simpan. `$_FILES['type']` berasal dari klien.
- **Rahasia (C2-23).** Nilai yang pernah masuk Git dianggap bocor: harus diganti, bukan sekadar dihapus.
- **Dependency (C2-25).** Script hanya memeriksa lock file. Kerentanan versi perlu `SECURITY TOOLS composer|npm|pip-audit --allow-tools` dengan izin, karena daftar paket dikirim ke layanan luar.
- **Enkripsi (C2-29).** Base64 bukan enkripsi. Cari HTTPS, cast `encrypted`, dan pengelolaan kunci.
- **Audit trail dan retensi (C2-27, C2-34).** Pencatatan harus memuat pelaku, waktu, objek, serta nilai lama dan baru.

Bila bukti kurang, gunakan NEEDS REVIEW. Jangan menebak.
