<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * A rule's opt-in to automatic linking (docs/federation.md, "Automatic linking"), off for every
 * rule. The previous release ignores the column and never links automatically.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('sign_in_rules', function (Blueprint $table): void {
            $table->boolean('automatic_linking')->default(false);
        });
    }

    public function down(): void
    {
        Schema::table('sign_in_rules', fn (Blueprint $table) => $table->dropColumn('automatic_linking'));
    }
};
