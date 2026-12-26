<?php
namespace App\Http\Controllers;

use App\Models\Absensi;

class RekamanController extends Controller
{
    public function show($id)
    {
        return response()->json(Absensi::findOrFail($id));
    }
}
