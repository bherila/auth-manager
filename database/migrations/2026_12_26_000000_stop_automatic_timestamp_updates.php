<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Stops MySQL and MariaDB from moving a stored time whenever its row is updated.
 *
 * With `explicit_defaults_for_timestamp` off (MariaDB's default before 10.10), a table's first
 * required TIMESTAMP column is declared DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP. An
 * UPDATE that doesn't name the column then sets it to now: counting an invitation as sent expired it.
 *
 * Only a column that still has ON UPDATE is altered, so an installation without the fault, a column
 * since made DATETIME, and a second run after an interruption are all left alone. The column stays a
 * TIMESTAMP: a change to DATETIME would convert each value through the session time zone and rebuild
 * the table, where this changes only the definition. The default is spelled out because, with the
 * setting off, a required TIMESTAMP without one would be given ON UPDATE again.
 *
 * Additive for the previous release, which runs unchanged against it.
 */
return new class extends Migration
{
    /** @return list<array{string, string}> every required TIMESTAMP column that is its table's first */
    private function columns(): array
    {
        return [
            [config('bherila-auth.two_factor.table', 'auth_two_factor_attempts'), 'expires_at'],
            ['access_invitations', 'expires_at'],
            ['invitation_acceptance_codes', 'expires_at'],
            ['directory_imports', 'created_at'],
            ['test_login_tickets', 'expires_at'],
            ['application_admissions', 'admitted_at'],
            ['application_invite_code_redemptions', 'redeemed_at'],
            ['api_grants', 'expires_at'],
        ];
    }

    public function up(): void
    {
        $connection = Schema::getConnection();
        if (! in_array($connection->getDriverName(), ['mysql', 'mariadb'], true)) {
            return;
        }

        foreach ($this->columns() as [$name, $column]) {
            [$schema, $table] = Schema::parseSchemaAndTable($name);
            $affected = $connection->selectFromWriteConnection(
                'select is_nullable as `nullable`, datetime_precision as `precision` from information_schema.columns
                where table_schema = coalesce(?, database()) and table_name = ? and column_name = ?
                and data_type = ? and extra like ?',
                [$schema, $connection->getTablePrefix().$table, $column, 'timestamp', '%on update%'],
            )[0] ?? null;
            if ($affected === null) {
                continue;
            }

            Schema::table($name, static function (Blueprint $blueprint) use ($affected, $column): void {
                $blueprint->timestamp($column, (int) $affected->precision)
                    ->nullable($affected->nullable === 'YES')->useCurrent()->change();
            });
        }
    }

    public function down(): void
    {
        // Nothing to undo: the automatic update is the fault.
    }
};
