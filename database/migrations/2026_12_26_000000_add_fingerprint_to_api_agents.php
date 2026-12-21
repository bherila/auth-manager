<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // Null for a registration made by an earlier release, which ApiClients fills in later.
        Schema::table('api_agents', function (Blueprint $table): void {
            $table->string('software_id')->nullable();
            $table->char('fingerprint', 64)->nullable()->index(ProviderSchema::name('api_agents_fingerprint'));
        });
    }

    public function down(): void
    {
        Schema::table('api_agents', function (Blueprint $table): void {
            $table->dropIndex(ProviderSchema::existingIndex('api_agents', 'api_agents_fingerprint'));
        });
        Schema::table('api_agents', function (Blueprint $table): void {
            $table->dropColumn(['software_id', 'fingerprint']);
        });
    }
};
