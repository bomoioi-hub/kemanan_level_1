# Keamanan GPS

Prinsip: koordinat dari perangkat adalah klaim, bukan bukti. Server yang memutuskan.

| Kontrol | Pemeriksaan |
|---|---|
| C-GPS-01 | Lintang -90..90, bujur -180..180, tolak 0,0 bila mustahil |
| C-GPS-02 | Polygon sah: minimal tiga titik, tertutup, urutan lat/lng tidak tertukar |
| C-GPS-03 | Point-in-polygon atau jarak dihitung ulang di server. Nilai `is_inside` atau `jarak` dari klien diabaikan |
| C-GPS-04 | `accuracy` disimpan dan dibatasi. Nilai 0 atau selalu sama patut dicurigai |
| C-GPS-05 | Bandingkan dengan titik sebelumnya: kecepatan mustahil ditandai untuk ditinjau |
| C-GPS-06 | Simpan titik saat absen saja, bukan pelacakan terus-menerus |
| C-GPS-07 | Koordinat tidak berada di URL atau log |
| C-GPS-08 | Hanya pegawai itu, atasannya, dan admin yang melihat |

Lokasi tiruan di peramban tidak dapat dicegah sepenuhnya. Sarankan lapisan tambahan: video langsung, QR yang berganti, atau jaringan kantor. Jangan menjanjikan deteksi pasti.

`GPS-NO-SERVER-CHECK` dapat keliru bila nama fungsi server tidak lazim. Baca controller absensi sebelum memverifikasi.
