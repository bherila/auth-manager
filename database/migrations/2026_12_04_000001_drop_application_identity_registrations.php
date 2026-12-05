<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Drops the receipts of the removed application identity registration API
 * (`POST /api/application-identities`). Nothing reads them any more: identities it created
 * are ordinary accounts, and their grants and access entries live in their own tables.
 * `down()` recreates the empty table exactly as 2026_11_27_000001 created it.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::dropIfExists('application_identity_registrations');
    }

    public function down(): void
    {
        if (Schema::hasTable('application_identity_registrations')) {
            return;
        }
        Schema::create('application_identity_registrations', function (Blueprint $table): void {
            $table->id();
            $table->string('client_id', 100);
            $table->uuid('external_id');
            $table->string('subject', 191);
            $table->string('request_digest', 64);
            $table->timestamps();
            $table->unique(['client_id', 'external_id'], ProviderSchema::generated('application_identity_registrations_client_id_external_id_unique'));
        });
    }
};
