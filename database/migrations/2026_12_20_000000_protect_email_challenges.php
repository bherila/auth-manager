<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    private function table(): string
    {
        return config('bherila-auth.two_factor.table', 'auth_two_factor_attempts');
    }

    public function up(): void
    {
        $table = $this->table();
        if (! Schema::hasColumn($table, 'challenge_ciphertext')) {
            Schema::table($table, static function (Blueprint $blueprint): void {
                $blueprint->text('challenge_ciphertext')->nullable();
            });
        }

        // A retry after an interrupted DDL migration skips already protected records.
        DB::table($table)->whereNull('challenge_ciphertext')->select(['id', 'token', 'code'])
            ->chunkById(200, static function ($rows) use ($table): void {
                foreach ($rows as $row) {
                    DB::table($table)->where('id', $row->id)->whereNull('challenge_ciphertext')->update([
                        'challenge_ciphertext' => Crypt::encryptString(json_encode([$row->token, $row->code], JSON_THROW_ON_ERROR)),
                        'token' => hash('sha256', $row->token),
                        'code' => '',
                    ]);
                }
            });
    }

    public function down(): void
    {
        // Rollback requires a fresh sign-in. Never restore plaintext challenges.
        DB::table($this->table())->whereNotNull('challenge_ciphertext')->delete();
        Schema::table($this->table(), static function (Blueprint $blueprint): void {
            $blueprint->dropColumn('challenge_ciphertext');
        });
    }
};
