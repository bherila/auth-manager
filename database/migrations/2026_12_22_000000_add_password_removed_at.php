<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('users', static function (Blueprint $table): void {
            $table->timestamp('password_removed_at')->nullable();
        });
    }

    public function down(): void
    {
        if (DB::table('users')->whereNotNull('password_removed_at')->exists()) {
            throw new RuntimeException('Restore password access before removing passwordless account state.');
        }
        Schema::table('users', static function (Blueprint $table): void {
            $table->dropColumn('password_removed_at');
        });
    }
};
