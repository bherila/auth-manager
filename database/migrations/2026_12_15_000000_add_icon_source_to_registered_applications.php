<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Where an application's launcher icon came from: `url` (an administrator's HTTPS address),
 * `upload` (an administrator's image), `site` (found on the application's own site) or
 * `application` (published by its client). Nullable and additive: the previous release ignores
 * it, and a row without one is read from its icon URL (ApplicationIcons::source()).
 */
return new class extends Migration
{
    public function getConnection(): ?string
    {
        return $this->connection ?? config('passport.connection');
    }

    public function up(): void
    {
        if (! Schema::connection($this->getConnection())->hasColumn('registered_applications', 'icon_source')) {
            Schema::connection($this->getConnection())->table('registered_applications', function (Blueprint $table): void {
                $table->string('icon_source', 16)->nullable()->after('icon_url');
            });
        }
    }

    public function down(): void
    {
        if (Schema::connection($this->getConnection())->hasColumn('registered_applications', 'icon_source')) {
            Schema::connection($this->getConnection())->table('registered_applications', function (Blueprint $table): void {
                $table->dropColumn('icon_source');
            });
        }
    }
};
