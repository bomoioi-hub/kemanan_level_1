# Gemini

## Gemini CLI

```text
./scripts/install.sh gemini
.\scripts\install.ps1 -Target gemini
```

Lokasi: `~/.gemini/skills/<nama>/` untuk pengguna dan `.gemini/skills/<nama>/` untuk proyek. Gemini CLI juga mengenali alias `.agents/skills/`, sehingga pemasangan untuk Codex dapat dipakai bersama. Pasang salah satu saja agar tidak ganda. Periksa dengan `/skills list`, lalu tulis `AUDIT SECURITY`. Gemini meminta persetujuan sebelum mengaktifkan skill.

Bila versi CLI Anda belum mendukung skill, salin isi `GEMINI.md` di folder ini ke `GEMINI.md` proyek.

## Aplikasi Gemini

Buat Gem, unggah `adapters/manual-mode.md` dan modul yang diperlukan, lalu gunakan isi `adapters/chatgpt/PROJECT_INSTRUCTIONS.md` sebagai instruksi. Mode ini manual.

Rujukan: https://geminicli.com/docs/cli/skills/ (diperiksa 27 Desember 2026)
