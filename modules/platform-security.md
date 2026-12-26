# Docker, cloud, mobile, IoT, dan AI

- **Docker.** Versi citra dikunci, `USER` non-root, tanpa `privileged` dan `docker.sock`, rahasia tidak di `ENV` atau lapisan citra. Port basis data hanya di 127.0.0.1.
- **Cloud.** Bucket privat, aturan jaringan sempit, kunci akses berumur pendek. Rentang 0.0.0.0/0 pada port 443 server web wajar, pada port 22 atau 3306 tidak.
- **Mobile.** Tanpa `debuggable`, HTTPS wajib, token di Keystore atau Keychain. Kunci di dalam APK dianggap publik.
- **IoT.** Kredensial Wi-Fi tidak di Git, MQTT memakai TLS dan akun per perangkat, pembaruan firmware bertanda tangan.
- **Aplikasi AI.** Kunci API hanya di backend. Keluaran model tidak langsung dieksekusi, dijadikan SQL, atau dicetak sebagai HTML. Dokumen dari pengguna dapat memuat prompt injection, sehingga aksi penting memerlukan konfirmasi. Data pribadi yang dikirim ke penyedia model harus disebutkan dalam kebijakan privasi.
