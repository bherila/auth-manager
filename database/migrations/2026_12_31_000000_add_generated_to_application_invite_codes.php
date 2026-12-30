<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Whether the provider chose an invite code's text (docs/application-access-lists.md, "Invite
 * codes"). A generated code cannot be guessed, so it can be shared as a link. Codes from before this
 * are not marked, since a chosen one looks the same, and keep the tighter limits. The previous
 * release ignores the column.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('application_invite_codes', function (Blueprint $table): void {
            $table->boolean('generated')->default(false)->after('personal');
        });
    }

    public function down(): void
    {
        Schema::table('application_invite_codes', fn (Blueprint $table) => $table->dropColumn('generated'));
    }
};
