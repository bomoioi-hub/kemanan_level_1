# ChatGPT dan Codex

## Codex CLI dan ekstensi IDE

```text
./scripts/install.sh codex
.\scripts\install.ps1 -Target codex
```

Codex membaca `~/.agents/skills/<nama>/` untuk pengguna dan `.agents/skills/<nama>/` di repositori. Panggil secara eksplisit:

```text
$ai-security-audit-skill AUDIT SECURITY
```

Pemanggilan eksplisit dianjurkan. Menurut dokumentasi OpenAI, sejak versi 0.176.0 Codex CLI tidak lagi menampilkan deskripsi skill pada daftar awal, sehingga pemilihan otomatis kurang dapat diandalkan. Deskripsi dapat dikembalikan dengan `omit_skill_descriptions = false` pada bagian `[features]` di `~/.codex/config.toml`.

Untuk proyek yang memakai `AGENTS.md`, salin isi `AGENTS.snippet.md`.

## ChatGPT

Skill mandiri tersedia pada aplikasi desktop ChatGPT dan dipanggil dengan `@`. Pada versi web tanpa skill mandiri, buat proyek, unggah `adapters/manual-mode.md` dan modul yang diperlukan, lalu tempel `PROJECT_INSTRUCTIONS.md` sebagai instruksi. Mode ini manual dan tidak menjalankan script terhadap folder Anda.

Rujukan: https://learn.chatgpt.com/docs/build-skills (diperiksa 27 Desember 2026)
