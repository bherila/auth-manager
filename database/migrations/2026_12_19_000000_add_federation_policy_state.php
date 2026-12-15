<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // Revisions distinguish transitions even within the same database timestamp.
        Schema::table('identity_providers', function (Blueprint $table): void {
            $table->unsignedBigInteger('revision')->default(1);
            $table->timestamp('tested_at')->nullable();
            $table->timestamp('disabled_at')->nullable();
            $table->timestamp('reenabled_at')->nullable();
        });
        Schema::table('sign_in_rules', function (Blueprint $table): void {
            $table->unsignedBigInteger('revision')->default(1);
        });
        Schema::table('linked_identities', function (Blueprint $table): void {
            // A short-lived renewal during an outage never overwrites an upstream renewal.
            $table->timestamp('outage_verified_at')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('linked_identities', fn (Blueprint $table) => $table->dropColumn('outage_verified_at'));
        Schema::table('sign_in_rules', fn (Blueprint $table) => $table->dropColumn('revision'));
        Schema::table('identity_providers', fn (Blueprint $table) => $table->dropColumn(['revision', 'tested_at', 'disabled_at', 'reenabled_at']));
    }
};
