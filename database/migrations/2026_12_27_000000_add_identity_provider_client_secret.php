<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * The client secret another Auth Manager instance hands over when the two are connected, encrypted
 * with the application key (docs/federation.md, "Connecting two instances"). The previous release
 * ignores the column and reports the provider as having no secret.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('identity_providers', function (Blueprint $table): void {
            $table->text('client_secret')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('identity_providers', fn (Blueprint $table) => $table->dropColumn('client_secret'));
    }
};
