<?php
use App\Http\Controllers\AbsensiController;
use App\Http\Controllers\RekamanController;
use Illuminate\Support\Facades\Route;

Route::post('/absensi', [AbsensiController::class, 'store']);
Route::get('/rekaman/{id}', [RekamanController::class, 'show']);
Route::post('/koreksi/{id}/setujui', [AbsensiController::class, 'setujui']);
