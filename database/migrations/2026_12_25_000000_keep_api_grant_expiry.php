<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * MariaDB can give the first TIMESTAMP column ON UPDATE CURRENT_TIMESTAMP. A renewal that leaves
 * `expires_at` as it was, as every one does once a connection reaches its absolute limit, does
 * not name the column, so the engine would set it to now and end the connection.
 *
 * DATETIME holds the same values, so the previous release runs unchanged against it.
 */
return new class extends Migration
{
    public function up(): void
    {
        if (in_array(Schema::getConnection()->getDriverName(), ['mysql', 'mariadb'], true)) {
            Schema::table('api_grants', function (Blueprint $table): void {
                $table->dateTime('expires_at')->change();
            });
        }
    }

    public function down(): void
    {
        // Nothing to undo: the earlier type is the fault.
    }
};
