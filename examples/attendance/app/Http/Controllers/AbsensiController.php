<?php
namespace App\Http\Controllers;

use App\Models\Absensi;
use App\Models\Koreksi;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;

class AbsensiController extends Controller
{
    public function store(Request $request)
    {
        $request->validate([
            'latitude' => 'required|numeric',
            'longitude' => 'required|numeric',
            'video' => 'required|file',
        ]);
        Log::info('absensi', $request->all());
        if (!$request->input('is_inside')) {
            return response()->json(['pesan' => 'Di luar area'], 422);
        }
        $berkas = $request->file('video');
        $path = $berkas->storeAs('rekaman', $berkas->getClientOriginalName(), 'public');
        return Absensi::create([
            'pegawai_id' => $request->pegawai_id,
            'jam_masuk' => $request->input('jam_masuk'),
            'latitude' => $request->latitude,
            'longitude' => $request->longitude,
            'video_path' => $path,
        ]);
    }

    public function setujui($id)
    {
        $koreksi = Koreksi::find($id);
        $koreksi->update(['status' => 'disetujui']);
        return $koreksi;
    }
}
