<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Per-type provider settings (docs/federation.md, "Provider types"), and the end of the `optional`
 * rule mode, which always behaved exactly as `preferred`. The previous release ignores the column
 * and reads `preferred`. Rule revisions stay as they are, so a sign-in in progress still completes.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('identity_providers', function (Blueprint $table): void {
            $table->json('type_settings')->nullable();
        });
        DB::table('sign_in_rules')->where('mode', 'optional')->update(['mode' => 'preferred']);
    }

    /** The mapped rules stay `preferred`: which of them were `optional` is not recorded. */
    public function down(): void
    {
        Schema::table('identity_providers', fn (Blueprint $table) => $table->dropColumn('type_settings'));
    }
};
