# Instalasi

## Persyaratan

- Python 3.9 atau lebih baru. Tidak ada paket tambahan yang wajib.
- Git, opsional, untuk `AUDIT CHANGES` dan pemeriksaan `.env` yang tercatat.
- Edge atau Chrome, opsional, untuk laporan PDF.

## Windows

1. Pasang Python dari python.org dan centang **Add python.exe to PATH**. Periksa dengan `python --version`.
2. Buka PowerShell di folder repositori.
3. Jalankan salah satu:

```text
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Target claude
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Target codex
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Target gemini
```

Tambahkan `-Project C:\xampp\htdocs\proyek` untuk memasang pada satu proyek saja. `ExecutionPolicy Bypass` hanya berlaku untuk satu perintah itu.

## Linux dan macOS

```text
sh scripts/install.sh claude
sh scripts/install.sh codex --project ~/proyek
```

Installer menampilkan folder tujuan, meminta konfirmasi, lalu menyalin berkas. Installer tidak mengunduh apa pun.

## Lokasi pemasangan

| Platform | Semua proyek | Satu proyek | Panduan |
|---|---|---|---|
| Claude Code | `~/.claude/skills/` | `.claude/skills/` | [adapters/claude](../adapters/claude/README.md) |
| Codex | `~/.agents/skills/` | `.agents/skills/` | [adapters/chatgpt](../adapters/chatgpt/README.md) |
| Gemini CLI | `~/.gemini/skills/` | `.gemini/skills/` | [adapters/gemini](../adapters/gemini/README.md) |

Aplikasi web tanpa akses terminal memakai [mode manual](../adapters/manual-mode.md).

## Memperbarui dan menghapus

Jalankan `git pull`, lalu ulangi installer. Untuk menghapus, hapus folder `ai-security-audit-skill` pada lokasi di atas.

## Push ke GitHub

Repositori resmi skill ini adalah https://github.com/bomoioi-hub/kemanan_level_1. Langkah berikut untuk menerbitkan salinan sendiri; ganti alamat `origin` dengan alamat repositori Anda.

1. Buat repositori kosong di GitHub, tanpa README, lisensi, atau `.gitignore`.
2. Di folder proyek:

```text
git init -b main
git add .
git status
git commit -m "Rilis awal AI Security Audit Skill 1.0.0"
git remote add origin https://github.com/bomoioi-hub/kemanan_level_1.git
git push -u origin main
```

Periksa keluaran `git status`: folder `.audit/` dan `dist/` tidak boleh ikut. 

### Uji otomatis di GitHub (opsional)

Salin `docs/github-actions-tests.yml` menjadi `.github/workflows/tests.yml`, lalu push. Tab **Actions** akan menjalankan uji di Windows dan Linux. Bila memakai token akses pribadi, token itu memerlukan izin `workflow`.

```text
mkdir .github\workflows
copy docs\github-actions-tests.yml .github\workflows\tests.yml
```
