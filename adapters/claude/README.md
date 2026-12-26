# Claude

## Claude Code

```text
./scripts/install.sh claude                      # Linux/macOS, semua proyek
.\scripts\install.ps1 -Target claude             # Windows, semua proyek
.\scripts\install.ps1 -Target claude -Project C:\xampp\htdocs\proyek
```

Lokasi menurut dokumentasi Claude Code: `~/.claude/skills/<nama>/` untuk pribadi dan `.claude/skills/<nama>/` untuk satu proyek. Buka sesi baru, lalu tulis `AUDIT SECURITY` atau `/ai-security-audit-skill`.

## Aplikasi Claude

Buat paket dengan `python scripts/package.py`, lalu unggah `dist/ai-security-audit-skill.zip` pada pengaturan Skills. Ketersediaannya bergantung pada paket langganan dan kebijakan organisasi. Script hanya berjalan bila eksekusi kode aktif, dan Claude hanya melihat berkas yang Anda lampirkan atau hubungkan.

## Progressive disclosure

Claude lebih dahulu melihat nama dan deskripsi, membaca `SKILL.md` saat dipakai, lalu membuka satu modul bila diperlukan.

Rujukan: https://code.claude.com/docs/en/skills
