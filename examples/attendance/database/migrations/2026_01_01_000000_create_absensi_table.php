<?php
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        Schema::create('absensi', function (Blueprint $table) {
            $table->id();
            $table->unsignedBigInteger('pegawai_id');
            $table->dateTime('jam_masuk');
            $table->double('latitude');
            $table->double('longitude');
            $table->text('face_descriptor')->nullable();
            $table->string('video_path');
        });
    }
};
