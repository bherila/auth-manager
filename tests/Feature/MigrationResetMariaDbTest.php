<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Group;
use Tests\TestCase;

/**
 * Every provider migration rolls back on MariaDB, standalone and embedded. MariaDB refuses to drop
 * a table another table's foreign key still references, which SQLite never checks: each down()
 * that keeps its table drops the keys it added before an earlier down() drops what they reference.
 */
#[Group('mariadb')]
class MigrationResetMariaDbTest extends TestCase
{
    private const CONNECTION = 'embedded-provider';

    private const PREFIX = 'auth_manager_';

    /**
     * What a full rollback keeps on purpose: the sign-in library's credentials and audit log
     * (unless `bherila-auth.migrations.drop_tables_on_rollback`), replay history, the directory
     * import receipt, and the migrations table itself.
     */
    private const KEPT = [
        'auth_audit_log',
        'auth_two_factor_attempts',
        'bherila_auth_delegated_nonces',
        'directory_imports',
        'migrations',
        'webauthn_credentials',
    ];

    protected function setUp(): void
    {
        parent::setUp();
        $this->assertContains(DB::connection()->getDriverName(), ['mysql', 'mariadb']);
        $this->assertSame('auth_manager_ci', DB::connection()->getDatabaseName());

        // Also drops whatever an earlier test left behind its prefix.
        $this->artisan('migrate:fresh')->assertSuccessful();
    }

    public function test_a_standalone_install_rolls_back_every_migration(): void
    {
        $this->assertTrue(Schema::hasTable('users'));
        $this->assertNotSame([], Schema::getForeignKeys('webauthn_credentials'));

        $this->artisan('migrate:reset', ['--force' => true])->assertSuccessful();

        $this->assertSame(0, DB::table('migrations')->count());
        $this->assertSame(self::KEPT, $this->tables());
        foreach (self::KEPT as $table) {
            $this->assertSame([], Schema::getForeignKeys($table), $table);
        }
    }

    public function test_an_embedded_install_rolls_back_every_migration_beside_the_host(): void
    {
        $host = (array) config('database.connections.'.config('database.default'));
        config(['database.connections.'.self::CONNECTION => ['prefix' => self::PREFIX, 'prefix_indexes' => true] + $host]);
        DB::purge(self::CONNECTION);
        $hostTables = $this->tables();
        $hostKeys = $this->foreignKeyNames($hostTables);

        $this->artisan('migrate', ['--database' => self::CONNECTION, '--force' => true])->assertSuccessful();
        $this->assertTrue(Schema::hasTable(self::PREFIX.'users'));
        $this->assertNotSame([], Schema::getForeignKeys(self::PREFIX.'webauthn_credentials'));

        $this->artisan('migrate:reset', ['--database' => self::CONNECTION, '--force' => true])->assertSuccessful();

        $this->assertSame(0, DB::connection(self::CONNECTION)->table('migrations')->count());
        $kept = array_map(static fn (string $table): string => self::PREFIX.$table, self::KEPT);
        $expected = [...$kept, ...$hostTables];
        sort($expected);
        $this->assertSame($expected, $this->tables());
        foreach ($kept as $table) {
            $this->assertSame([], Schema::getForeignKeys($table), $table);
        }
        // The host's schema, in the same database, is untouched.
        $this->assertSame($hostKeys, $this->foreignKeyNames($hostTables));
    }

    /** @return list<string> every table in the database, by full name */
    private function tables(): array
    {
        $tables = Schema::getTableListing(schemaQualified: false);
        sort($tables);

        return array_values($tables);
    }

    /**
     * @param  list<string>  $tables
     * @return array<string, list<string>>
     */
    private function foreignKeyNames(array $tables): array
    {
        $names = [];
        foreach ($tables as $table) {
            $names[$table] = array_column(Schema::getForeignKeys($table), 'name');
            sort($names[$table]);
        }

        return $names;
    }
}
