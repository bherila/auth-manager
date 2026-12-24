<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * The weakest sign-in each application accepts (docs/minimum-sign-in.md): for new sign-ins and
 * connections, and for the refreshes of existing ones. Null accepts any. The previous release
 * ignores both columns.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::connection($this->getConnection())->table('registered_applications', function (Blueprint $table): void {
            $table->string('minimum_sign_in', 32)->nullable()->after('return_expired_invites');
            $table->string('minimum_sign_in_on_refresh', 32)->nullable()->after('minimum_sign_in');
        });
    }

    public function down(): void
    {
        Schema::connection($this->getConnection())->table('registered_applications',
            fn (Blueprint $table) => $table->dropColumn(['minimum_sign_in', 'minimum_sign_in_on_refresh']));
    }

    public function getConnection(): ?string
    {
        return $this->connection ?? config('passport.connection');
    }
};
