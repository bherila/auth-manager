<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * The sign-in library's tables outlive a rollback unless `bherila-auth.migrations.drop_tables_on_rollback`,
 * but their foreign keys to users do not: 0001_01_01_000000's down() drops users after them, which
 * MySQL and MariaDB refuse while a key points at it (MigrationResetMariaDbTest), and SQLite answers
 * by deleting the rows the keys cascade to.
 */
final class KeptAuthTablesRollbackTest extends TestCase
{
    use RefreshDatabase;

    private const KEPT = ['webauthn_credentials', 'auth_two_factor_attempts', 'auth_audit_log'];

    public function test_rolling_back_keeps_the_tables_and_their_rows_but_drops_their_keys_to_users(): void
    {
        $user = User::factory()->create();
        DB::table('webauthn_credentials')->insert(['user_id' => $user->id, 'credential_id' => 'synthetic-credential', 'public_key' => 'synthetic-key']);
        DB::table('auth_two_factor_attempts')->insert(['user_id' => $user->id, 'token' => 'synthetic-token', 'code' => '123456', 'expires_at' => now()]);
        DB::table('auth_audit_log')->insert(['user_id' => $user->id, 'acting_user_id' => $user->id, 'event' => 'login', 'succeeded' => true]);
        foreach (self::KEPT as $table) {
            $this->assertNotSame([], Schema::getForeignKeys($table), $table);
        }

        foreach ([$this->migration('2026_06_05_000000_create_auth_audit_log_table'), $this->migration('2026_05_03_000000_create_bherila_auth_tables')] as $migration) {
            $migration->down();
            $migration->down();
        }

        foreach (self::KEPT as $table) {
            $this->assertSame([], Schema::getForeignKeys($table), $table);
            $this->assertSame(1, DB::table($table)->where('user_id', $user->id)->count(), $table);
        }
        $this->assertTrue(Schema::hasIndex('webauthn_credentials', ['credential_id_hash'], 'unique'));

        Schema::drop('users');
        foreach (self::KEPT as $table) {
            $this->assertSame(1, DB::table($table)->count(), $table);
        }
    }

    public function test_rolling_back_with_drop_tables_on_rollback_drops_the_tables(): void
    {
        config(['bherila-auth.migrations.drop_tables_on_rollback' => true]);

        $this->migration('2026_06_05_000000_create_auth_audit_log_table')->down();
        $this->migration('2026_05_03_000000_create_bherila_auth_tables')->down();

        foreach (self::KEPT as $table) {
            $this->assertFalse(Schema::hasTable($table), $table);
        }
        Schema::drop('users');
    }

    private function migration(string $name): object
    {
        return require database_path("migrations/{$name}.php");
    }
}
