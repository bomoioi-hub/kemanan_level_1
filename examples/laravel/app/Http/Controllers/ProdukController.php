<?php
namespace App\Http\Controllers;

use App\Models\Produk;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class ProdukController extends Controller
{
    public function index(Request $request)
    {
        $cari = $request->input('q');
        return response()->json(DB::select("SELECT * FROM produk WHERE nama LIKE '%$cari%'"));
    }

    public function store(Request $request)
    {
        return Produk::create($request->all());
    }
}
