<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Sign-up at the provider (docs/application-registration.md, "Sign-up page"): someone without an
 * account asks for a sign-up link to an application that takes sign-ups, and the link is an
 * invitation marked `registration`, with no inviter, no roles and no code. Additive: the previous
 * release ignores the column, and every existing invitation is not one.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('access_invitations', function (Blueprint $table): void {
            $table->boolean('registration')->default(false)->after('invite_code_id');
        });
    }

    public function down(): void
    {
        Schema::table('access_invitations', function (Blueprint $table): void {
            $table->dropColumn('registration');
        });
    }
};
