# Troubleshooting

| Gejala | Penyebab dan tindakan |
|---|---|
| `python` tidak dikenali | Pasang Python dan aktifkan opsi PATH, atau gunakan `py` di Windows. Di Linux gunakan `python3` |
| Skrip `.ps1` diblokir | Jalankan dengan `powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Target claude` |
| Skill tidak muncul | Buka sesi baru. Pastikan `SKILL.md` berada tepat di dalam folder `ai-security-audit-skill`. Di Codex panggil dengan `$ai-security-audit-skill` |
| "Belum ada hasil audit" | Jalankan `AUDIT SECURITY` dengan `--path` yang sama |
| "Tidak ada berkas kode" | `--path` menunjuk folder kosong atau folder yang dikecualikan |
| `AUDIT CHANGES` tidak menemukan perubahan | Tidak ada berkas berubah sejak audit terakhir. Pakai `--since main` untuk membandingkan branch |
| Audit penuh berjalan lagi | Aturan diperbarui, teknologi baru terdeteksi, atau lebih dari separuh berkas berubah. Alasannya tertulis pada baris Audit Mode |
| Temuan "header tidak ditemukan" padahal sudah dipasang | Header dipasang di luar repositori. Jalankan `SECURITY DYNAMIC` pada server lokal |
| PDF gagal | Edge atau Chrome tidak ditemukan. Buka laporan HTML, lalu Cetak > Simpan sebagai PDF |
| `npm audit` atau `composer audit` gagal | Perlu lock file dan koneksi internet |
| JSON tidak valid di `.audit` | Berkas pernah diubah manual. Hapus dengan `SECURITY CLEAR --yes`, lalu audit ulang. Penandaan ikut terhapus |
| Terlalu banyak alarm palsu | Tandai dengan `SECURITY MARK ... NOT APPLICABLE`, atau kecualikan folder contoh dengan `--exclude` |

Saat melaporkan masalah di GitHub, sertakan versi (`python scripts/audit.py --version`), sistem operasi, dan potongan kode sintetis. Jangan melampirkan `.audit` dari proyek nyata.
