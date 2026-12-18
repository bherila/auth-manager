<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('api_agents', function (Blueprint $table): void {
            $table->uuid('id')->primary();
            $table->string('name', 100);
            $table->json('redirect_uris');
            $table->foreignId('user_id')->nullable()->constrained()->cascadeOnDelete();
            $table->timestamps();
        });

        Schema::create('api_grants', function (Blueprint $table): void {
            $table->uuid('id')->primary();
            $table->foreignId('user_id')->constrained()->cascadeOnDelete();
            $table->foreignUuid('client_id')->constrained('api_agents')->cascadeOnDelete();
            $table->string('api', 64);
            $table->text('resource');
            $table->char('policy_hash', 64);
            $table->unsignedBigInteger('credential_version');
            $table->unsignedBigInteger('recovery_epoch');
            $table->json('authentication');
            $table->text('redirect_uri');
            $table->char('challenge', 43);
            $table->char('code_hash', 64)->unique();
            $table->char('access_hash', 64)->nullable()->unique();
            $table->char('refresh_hash', 64)->nullable()->unique();
            $table->timestamp('expires_at')->index();
            $table->timestamps();
        });
        Schema::create('api_refreshes', function (Blueprint $table): void {
            $table->char('digest', 64)->primary();
            $table->foreignUuid('grant_id')->constrained('api_grants')->cascadeOnDelete();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('api_refreshes');
        Schema::dropIfExists('api_grants');
        Schema::dropIfExists('api_agents');
    }
};
