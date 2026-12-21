<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('api_personal_tokens', function (Blueprint $table): void {
            $table->uuid('id')->primary();
            $table->foreignId('user_id')->constrained()->cascadeOnDelete();
            $table->string('name', 100);
            $table->string('api', 64);
            $table->text('resource');
            $table->json('scopes');
            $table->char('token_hash', 64)->unique();
            $table->unsignedBigInteger('credential_version');
            $table->unsignedBigInteger('recovery_epoch');
            // DATETIME: MariaDB can give the first TIMESTAMP column ON UPDATE CURRENT_TIMESTAMP,
            // and recording a use must not expire the token.
            $table->dateTime('expires_at')->index();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('api_personal_tokens');
    }
};
