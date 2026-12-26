# Contoh aplikasi

CONTOH SENGAJA RENTAN untuk pengujian ASAS. Jangan dipakai di server. Semua nama, kunci, dan data bersifat sintetis. Contoh ini potongan kode, bukan aplikasi yang dapat dijalankan.

- `laravel/` berisi kelemahan umum Laravel: nilai bawaan debug aktif, raw query, mass assignment, dan CORS terbuka.
- `attendance/` berisi kelemahan khas absensi GPS dan kamera: status area dari klien, waktu dari klien, dan rekaman di disk publik.
- `sample-report/` berisi laporan yang benar-benar dihasilkan ASAS dari `attendance/`.

Coba dari akar repositori:

```text
python scripts/audit.py AUDIT SECURITY --path examples/attendance
```
