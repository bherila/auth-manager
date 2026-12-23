<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('api_consents', function (Blueprint $table): void {
            $table->uuid('id')->primary();
            $table->foreignId('user_id')->constrained()->cascadeOnDelete();
            $table->foreignUuid('client_id')->constrained('api_agents')->cascadeOnDelete();
            $table->string('api', 64);
            $table->json('scopes');
            $table->char('text_hash', 64);
            // The scopes approved at each redirect URI. Without it, the consent screen is shown again.
            $table->json('redirects')->nullable();
            $table->unsignedBigInteger('recovery_epoch');
            $table->dateTime('first_granted_at');
            $table->dateTime('last_granted_at');
            $table->timestamp('last_used_at')->nullable();
            $table->timestamp('revoked_at')->nullable()->index();
            $table->timestamps();
            $table->unique(['user_id', 'client_id', 'api'], ProviderSchema::name('api_consents_subject_client_api'));
        });

        // Grants made before consent records carried only the connection scope.
        Schema::table('api_grants', function (Blueprint $table): void {
            $table->json('scopes')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('api_grants', function (Blueprint $table): void {
            $table->dropColumn('scopes');
        });
        Schema::dropIfExists('api_consents');
    }
};
