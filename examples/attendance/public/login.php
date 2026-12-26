<?php
$db = new mysqli('localhost', 'root', '', 'absensi');
$hasil = $db->query("SELECT * FROM pegawai WHERE nip = '" . $_POST['nip'] . "'");
$pegawai = $hasil->fetch_assoc();
if ($pegawai && $pegawai['password'] === md5($_POST['password'])) {
    echo 'Selamat datang ' . $_GET['nama'];
}
