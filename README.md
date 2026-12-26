# AI Security Audit Skill (ASAS)

Skill audit keamanan aplikasi untuk Claude, Codex/ChatGPT, dan Gemini. Script lokal mencari calon kelemahan, lalu AI hanya membaca baris yang ditunjuk. Kode sumber tidak perlu dikirim seluruhnya ke AI.

ASAS bersifat defensif, berjalan offline dengan pustaka standar Python, dan tidak memerlukan API berbayar.

## Quick Start

Syarat: Python 3.9 atau lebih baru.

**1. Unduh**

```text
git clone https://github.com/bomoioi-hub/kemanan_level_1.git ai-security-audit-skill
cd ai-security-audit-skill
```

**2. Pasang sebagai skill** (pilih `claude`, `codex`, atau `gemini`)

```text
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Target claude     (Windows)
sh scripts/install.sh claude                                                    (Linux/macOS)
```

**3. Buka proyek Anda di asisten AI, lalu tulis**

```text
AUDIT SECURITY
```

Tanpa asisten AI, perintah yang sama dapat dijalankan langsung:

```text
python scripts/audit.py AUDIT SECURITY --path C:\xampp\htdocs\proyek
```

## Contoh keluaran

Dipotong dari hasil audit [contoh aplikasi absensi](examples/attendance), yang sengaja dibuat rentan:

```text
RISK SUMMARY
Very Low    : 5
Low         : 4
Medium      : 17
High        : 5
Critical    : 1
Not Tested  : 59 kontrol, 25 perlu tinjauan

FINDINGS
ID | Risk | File | Issue | Priority | Status
DB-002 | Kritis 25 | public/login.php:3 | SQL Injection: input pengguna langsung di query | P0 | FAIL
GPS-005 | Tinggi 16 | app/Http/Controllers/AbsensiController.php:19 | Status di dalam area dipercaya dari klien | P1 | WARNING
```

Laporan lengkapnya ada di [examples/sample-report](examples/sample-report).

## Fitur

- **92 aturan deteksi dan 99 kontrol**: 20 kontrol level 1, 35 kontrol level 2, serta kontrol GPS, kamera, absensi, role, dan privasi.
- **Pelacakan asal input** dalam satu fungsi, sehingga query dengan input pengguna dinilai lebih tinggi daripada query yang asalnya belum jelas.
- **Audit inkremental** berdasarkan hash berkas atau Git diff. ID temuan bertahan antar-audit.
- **Laporan** Markdown, JSON, HTML, DOCX, PDF (memakai Edge atau Chrome yang terpasang), dan dasbor lokal.
- **SECURITY FIX** dengan kode sebelum dan sesudah, risiko regresi, dan uji.
- **Integrasi opsional** dengan Bandit, Gitleaks, Composer Audit, npm audit, dan pip-audit. Hanya berjalan setelah diizinkan.

## Perintah yang paling sering dipakai

| Perintah | Kegunaan |
|---|---|
| `AUDIT SECURITY` | Level 1 dan 2 serta modul yang relevan |
| `AUDIT CHANGES` | Hanya kode yang berubah |
| `AUDIT GPS`, `AUDIT CAMERA`, `AUDIT ATTENDANCE` | Modul absensi |
| `SECURITY REPORT FULL` | Laporan lengkap |
| `SECURITY FIX DB-002` | Rincian perbaikan satu temuan |
| `SECURITY RECHECK` | Periksa ulang setelah perbaikan |
| `SECURITY HELP` | Semua perintah |

## Batas yang perlu diketahui

Hasil ASAS adalah titik awal pemeriksaan, bukan sertifikat aman. Pola kode dapat keliru ke dua arah, dan otorisasi tetap memerlukan pembacaan manusia atau AI. Karena itu hasil otomatis hampir selalu berstatus `Partial`. Penjelasannya ada di [docs/security-methodology.md](docs/security-methodology.md).

Gunakan hanya pada aplikasi milik sendiri atau yang izinnya Anda pegang.

## Dokumentasi

[Instalasi](docs/installation.md) · [Panduan pengguna](docs/user-guide.md) · [Metodologi](docs/security-methodology.md) · [Panduan developer](docs/developer-guide.md) · [Troubleshooting](docs/troubleshooting.md)

## Lisensi

MIT. Lihat [LICENSE](LICENSE).
