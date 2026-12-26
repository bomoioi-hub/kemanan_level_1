# Changelog

## 1.0.0 - 2026-12-27

Rilis awal.

- 92 aturan, 99 kontrol, 39 templat perbaikan.
- Audit inkremental, penandaan temuan, dan riwayat lokal.
- Laporan Markdown, JSON, HTML, DOCX, PDF, dan dasbor.
- Adapter Claude, Codex/ChatGPT, dan Gemini, serta mode manual.

Penyesuaian terhadap rancangan awal:

- Berkas `core/` memakai garis bawah agar dapat diimpor Python.
- Modul `attendance-security`, `platform-security`, dan `security-fix` ditambahkan.
- Aturan disimpan sebagai JSON di `rules/` agar mudah diperluas tanpa mengubah kode.
