<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function getConnection(): ?string
    {
        return $this->connection ?? config('passport.connection');
    }

    /** An optional administrator-set HTTPS image shown on the provider's application launcher. */
    public function up(): void
    {
        if (! Schema::connection($this->getConnection())->hasColumn('registered_applications', 'icon_url')) {
            Schema::connection($this->getConnection())->table('registered_applications', function (Blueprint $table): void {
                $table->string('icon_url', 2048)->nullable()->after('launch_url');
            });
        }
    }

    public function down(): void
    {
        if (Schema::connection($this->getConnection())->hasColumn('registered_applications', 'icon_url')) {
            Schema::connection($this->getConnection())->table('registered_applications', function (Blueprint $table): void {
                $table->dropColumn('icon_url');
            });
        }
    }
};
