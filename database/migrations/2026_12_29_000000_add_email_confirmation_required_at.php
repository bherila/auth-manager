<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * When an administrator last asked for a person's address to be confirmed again
 * (docs/account-management-contract.md). A confirmation link mailed before then no longer opens.
 * The previous release ignores the column.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('users', function (Blueprint $table): void {
            $table->dateTime('email_confirmation_required_at')->nullable()->after('email_proven_at');
        });
    }

    public function down(): void
    {
        Schema::table('users', fn (Blueprint $table) => $table->dropColumn('email_confirmation_required_at'));
    }
};
