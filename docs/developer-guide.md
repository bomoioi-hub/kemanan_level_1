# Panduan developer

## Arsitektur

```text
scripts/audit.py        antarmuka perintah
core/project_detector   teknologi -> modul relevan
core/scanner            aturan JSON -> temuan dan penunjuk bukti
core/risk_engine        likelihood x impact -> tingkat dan prioritas
core/incremental_audit  hash, penggabungan temuan, riwayat
core/audit_runner       alur audit, status kontrol, penandaan, uji dinamis
core/external_tools     Bandit, Gitleaks, Composer, npm, pip-audit
core/report_generator   Markdown, HTML, DOCX, PDF, JSON, dasbor
```

Nama berkas di `core/` memakai garis bawah karena Python tidak dapat mengimpor modul yang namanya memuat tanda hubung.

| Folder | Isi |
|---|---|
| `rules/` | Aturan deteksi per modul |
| `config/controls.json` | Daftar kontrol dan pola penunjuk bukti |
| `config/evidence.json` | Pola untuk aturan jenis `absent` |
| `config/fixes.json` | Templat SECURITY FIX |
| `modules/` | Panduan penilaian untuk AI |
| `templates/` | Susunan laporan dan contoh temuan |

## Menambah aturan

Tambahkan objek ke `rules/<modul>.json`:

```json
{
 "id": "PHP-CONTOH",
 "control": "C2-10",
 "module": "level-2",
 "level": 2,
 "title": "Judul singkat",
 "likelihood": 3,
 "impact": 4,
 "confidence": "medium",
 "pattern": "fungsi_berbahaya\\s*\\(",
 "ext": ["php"],
 "cwe": "CWE-20",
 "owasp": "A05:2025",
 "description": "Apa yang ditemukan.",
 "effect": "Akibatnya.",
 "recommendation": "Tindakan.",
 "fix": "validated"
}
```

| Kolom opsional | Fungsi |
|---|---|
| `files`, `skip_files` | Pola nama berkas |
| `flags: "i"` | Abaikan besar kecil huruf |
| `unless` | Lewati bila pola ini ada di baris yang sama |
| `unless_near`, `near` | Lewati bila ada di baris sekitar |
| `if_file`, `unless_file` | Syarat pada seluruh berkas |
| `once` | Satu temuan per berkas |
| `comments` | Periksa juga baris komentar |
| `taint: "boost"` | Naikkan skor bila input pengguna terlihat mengalir |
| `taint: "require"` | Hanya laporkan bila input pengguna terlihat mengalir |
| `type: "absent"`, `evidence` | Laporkan bila bukti tidak ditemukan di seluruh proyek |
| `tech`, `tech_all` | Aktif bila salah satu, atau semua, teknologi terdeteksi |

`confidence` menentukan status awal: `high` menjadi FAIL, `medium` WARNING, `low` NEEDS REVIEW. Pakai nomor CWE yang sudah Anda periksa di cwe.mitre.org.

Setiap aturan baru memerlukan kasus positif dan negatif pada `RuleBehaviourTest.KASUS` di `tests/test_engine.py`.

## Menambah modul

1. Buat `rules/<modul>.json` dan `modules/<modul>.md` (usahakan di bawah 400 token).
2. Tambahkan nama modul ke `ALL_MODULES` dan `relevant_modules` di `core/project_detector.py`.
3. Tambahkan cakupan ke `SCOPES` dan nama berkas ke `MODULE_FILES` di `core/audit_runner.py`.
4. Bila perlu awalan ID baru, ubah `PREFIX` di `core/scanner.py`.
5. Tambahkan kontrol ke `config/controls.json` dan uji.

## Data audit

| Berkas `.audit/` | Isi |
|---|---|
| `project-profile.json` | Teknologi, modul, dan hash lock file |
| `findings.json` | Semua temuan dan penilaian kontrol manual |
| `file-hashes.json` | Hash dan penunjuk bukti per berkas |
| `audit-summary.json` | Ringkasan terakhir |
| `audit-history.json` | Maksimal 100 audit terakhir |

Sidik jari temuan dibuat dari baris yang sudah disamarkan, sehingga tidak dapat dipakai menebak rahasia. Cache batal otomatis saat aturan atau pemindai berubah.

## Menjalankan uji

```text
python -m unittest discover -s tests -t . -v
```

Token palsu pada uji dirakit saat berjalan agar tidak memicu push protection GitHub. Pertahankan cara ini. Jangan memakai data pribadi nyata.

## Rilis

1. Ubah `__version__` di `core/__init__.py` dan `CHANGELOG.md`.
2. Jalankan uji, lalu `python scripts/package.py` untuk membuat `dist/ai-security-audit-skill.zip`.
3. Buat tag, misalnya `git tag v1.0.0`, lalu push.
