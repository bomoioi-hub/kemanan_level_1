# Otorisasi

Script hanya dapat menunjuk calon kelemahan. Penilaian di sini memerlukan pembacaan kode.

1. Buat matriks singkat: role x aksi (lihat, ubah, setujui, ekspor) dari rute dan middleware.
2. Untuk tiap `find($id)`: apakah hasilnya dicocokkan dengan pengguna, unit, atau atasan? Pemeriksaan dapat berada di Policy, FormRequest, middleware, atau global scope. Cek sebelum menyatakan IDOR.
3. Menyembunyikan tombol di tampilan bukan otorisasi.
4. Periksa jalur samping: ekspor Excel, unduhan berkas, endpoint AJAX, dan API versi lama.
5. Pastikan pengguna tidak dapat mengubah role, unit, atau atasannya sendiri.

| Role | Batas yang wajar |
|---|---|
| Super Admin | Semua data, setiap aksi tercatat |
| Administrator | Data instansinya |
| Kepala instansi | Baca rekap instansi, tanpa mengubah data mentah |
| Atasan langsung | Hanya bawahan menurut struktur organisasi |
| Pegawai | Hanya datanya sendiri |
| Operator | Input terbatas, tanpa persetujuan |

IDOR atas data pribadi: L4xI4. Bila ID acak (UUID), likelihood dapat turun tetapi kelemahannya tetap ada.
