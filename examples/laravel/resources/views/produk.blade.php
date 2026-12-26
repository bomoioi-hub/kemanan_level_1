<h1>{{ $produk->nama }}</h1>
<div>{!! $produk->deskripsi !!}</div>
<form method="post" action="/produk/ulasan">
    <textarea name="isi"></textarea>
</form>
