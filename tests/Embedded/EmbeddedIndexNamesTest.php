<?php

namespace Tests\Embedded;

use BWH\AuthManager\Embedded\EmbeddedConfig;
use BWH\AuthManager\Support\Mount;
use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Config\Repository;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * SQLite index names are database-wide. A host and the provider sharing one SQLite database
 * must never need the same index name, whichever names the host's own migrations chose.
 */
class EmbeddedIndexNamesTest extends EmbeddedTestCase
{
    private const PREFIX = 'auth_manager_';

    /**
     * Tables created by a migration later than 2026_12_06_000000_prefix_provider_index_names. No
     * release ever left their indexes unprefixed, so the upgrade test does not pretend one did.
     */
    private const CREATED_AFTER_THE_RENAME = ['provider_impersonations'];

    public function test_a_fresh_install_beside_a_host_using_the_same_index_names_migrates(): void
    {
        $this->useNewDatabase();
        // The host's own tables, as auth-laravel and Laravel's default migrations name them
        // on a connection without `prefix_indexes` (SQLite's default).
        $host = Schema::connection('host');
        $host->create('users', function (Blueprint $table): void {
            $table->id();
            $table->string('email')->unique();
            $table->string('user_role')->index('users_user_role_index');
            $table->string('subject')->nullable()->unique('users_subject_unique');
        });
        $host->create('sessions', function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->foreignId('user_id')->nullable()->index();
            $table->integer('last_activity')->index();
        });
        $host->create('provider_remembered_logins', function (Blueprint $table): void {
            $table->id();
            $table->string('guard', 191);
            $table->string('user_id', 191);
            $table->unique(['guard', 'user_id'], 'provider_remembered_logins_guard_user');
        });
        $host->create('outbound_mail_messages', function (Blueprint $table): void {
            $table->id();
            $table->string('state');
            $table->timestamp('state_changed_at')->nullable();
            $table->index(['state', 'state_changed_at'], 'outbound_mail_state');
        });
        $hostIndexes = $this->indexNames(fn (string $name): bool => ! str_starts_with($name, self::PREFIX));

        $this->artisan('auth-manager:migrate')->assertSuccessful();

        $this->assertEveryProviderIndexIsPrefixed();
        $this->assertSame($hostIndexes, $this->indexNames(fn (string $name): bool => ! str_starts_with($name, self::PREFIX)));
        $this->assertTrue(Schema::connection(Mount::EMBEDDED_CONNECTION)->hasIndex('provider_remembered_logins', self::PREFIX.'provider_remembered_logins_guard_user'));

        // Each table keeps its own uniqueness, independently of the other's.
        $row = ['guard' => 'synthetic-guard', 'user_id' => '7'];
        DB::connection('host')->table('provider_remembered_logins')->insert($row);
        $provider = DB::connection(Mount::EMBEDDED_CONNECTION)->table('provider_remembered_logins');
        $provider->insert($row + ['provider' => 'example', 'subject' => '7', 'generation' => 1, 'token_hash' => str_repeat('a', 64), 'recorded_at' => now()]);
        $this->expectException(QueryException::class);
        DB::connection('host')->table('provider_remembered_logins')->insert($row);
    }

    public function test_an_existing_install_gets_prefixed_names_without_losing_rows_or_uniqueness(): void
    {
        $schema = Schema::connection(Mount::EMBEDDED_CONNECTION);
        // As an earlier release left them: explicit names unprefixed, and generated names too
        // where the host's connection did not set `prefix_indexes`.
        foreach ($this->providerIndexes() as $table => $indexes) {
            if (in_array($table, self::CREATED_AFTER_THE_RENAME, true)) {
                continue;
            }
            foreach ($indexes as $index) {
                $schema->table($table, fn (Blueprint $blueprint) => $blueprint->renameIndex($index, substr($index, strlen(self::PREFIX))));
            }
        }
        $this->assertNotContains(self::PREFIX.'provider_remembered_logins_guard_user', $this->indexNames());
        $this->assertContains('provider_remembered_logins_guard_user', $this->indexNames());
        $this->assertContains('users_email_unique', $this->indexNames());
        $row = ['guard' => 'synthetic-guard', 'user_id' => '7', 'provider' => 'example', 'subject' => '7',
            'generation' => 1, 'token_hash' => str_repeat('a', 64), 'recorded_at' => now()];
        DB::connection(Mount::EMBEDDED_CONNECTION)->table('provider_remembered_logins')->insert($row);
        DB::connection(Mount::EMBEDDED_CONNECTION)->table('migrations')->where('migration', '2026_12_06_000000_prefix_provider_index_names')->delete();

        $this->artisan('auth-manager:migrate')->assertSuccessful();
        $this->assertEveryProviderIndexIsPrefixed();
        $after = $this->indexNames();
        $this->assertContains(self::PREFIX.'provider_remembered_logins_guard_user', $after);
        $this->assertContains(self::PREFIX.'users_email_unique', $after);
        $this->assertSame(1, DB::connection(Mount::EMBEDDED_CONNECTION)->table('provider_remembered_logins')->count());

        // A second run changes nothing.
        DB::connection(Mount::EMBEDDED_CONNECTION)->table('migrations')->where('migration', '2026_12_06_000000_prefix_provider_index_names')->delete();
        $this->artisan('auth-manager:migrate')->assertSuccessful();
        $this->assertSame($after, $this->indexNames());

        $this->expectException(QueryException::class);
        DB::connection(Mount::EMBEDDED_CONNECTION)->table('provider_remembered_logins')->insert($row);
    }

    public function test_a_mixed_case_prefix_is_applied_once_and_a_rerun_changes_nothing(): void
    {
        $this->useNewDatabase();
        $prefix = 'Host_Auth_Manager_';
        config(['database.connections.'.Mount::EMBEDDED_CONNECTION.'.prefix' => $prefix]);
        DB::purge(Mount::EMBEDDED_CONNECTION);

        $this->artisan('auth-manager:migrate')->assertSuccessful();
        $before = $this->indexNames();
        $generated = strtolower($prefix);
        $this->assertContains($generated.'users_email_unique', $before);
        $this->assertContains($prefix.'provider_remembered_logins_guard_user', $before);
        foreach ($before as $name) {
            $this->assertStringNotContainsString($generated.$generated, strtolower($name), "{$name} is prefixed twice.");
        }

        DB::connection(Mount::EMBEDDED_CONNECTION)->table('migrations')->where('migration', '2026_12_06_000000_prefix_provider_index_names')->delete();
        $this->artisan('auth-manager:migrate')->assertSuccessful();
        $this->assertSame($before, $this->indexNames());
    }

    public function test_a_host_declared_sqlite_connection_prefixes_generated_names_unless_it_chose_otherwise(): void
    {
        $declared = fn (array $connection): Repository => new Repository(['database' => [
            'default' => 'host',
            'connections' => ['host' => ['driver' => 'sqlite', 'database' => ':memory:'], Mount::EMBEDDED_CONNECTION => $connection],
        ]]);

        $config = $declared(['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => self::PREFIX]);
        EmbeddedConfig::apply($config);
        $this->assertTrue($config->get('database.connections.'.Mount::EMBEDDED_CONNECTION.'.prefix_indexes'));

        $config = $declared(['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => self::PREFIX, 'prefix_indexes' => false]);
        EmbeddedConfig::apply($config);
        $this->assertFalse($config->get('database.connections.'.Mount::EMBEDDED_CONNECTION.'.prefix_indexes'));
    }

    public function test_generated_names_stay_where_the_connection_does_not_prefix_them(): void
    {
        $this->useNewDatabase();
        config(['database.connections.'.Mount::EMBEDDED_CONNECTION.'.prefix_indexes' => false]);
        DB::purge(Mount::EMBEDDED_CONNECTION);

        $this->artisan('auth-manager:migrate')->assertSuccessful();
        $names = $this->indexNames();
        // What a later dropIndex([...columns]) derives on this connection is what is there.
        $this->assertContains('users_email_unique', $names);
        $this->assertContains('access_invitations_requesting_client_id_created_at_index', $names);
        $this->assertContains(self::PREFIX.'provider_remembered_logins_guard_user', $names);
    }

    public function test_an_upgrade_with_a_prefix_a_table_name_starts_with_renames_its_generated_index(): void
    {
        $this->useNewDatabase();
        config(['database.connections.'.Mount::EMBEDDED_CONNECTION.'.prefix' => 'access_']);
        DB::purge(Mount::EMBEDDED_CONNECTION);
        $this->artisan('auth-manager:migrate')->assertSuccessful();
        $prefixed = 'access_access_invitations_requesting_client_id_created_at_index';
        $this->assertContains($prefixed, $this->indexNames());

        // As an earlier release left it, before generated names carried the prefix.
        $natural = 'access_invitations_requesting_client_id_created_at_index';
        Schema::connection(Mount::EMBEDDED_CONNECTION)->table('access_invitations', fn (Blueprint $table) => $table->renameIndex($prefixed, $natural));
        DB::connection(Mount::EMBEDDED_CONNECTION)->table('migrations')->where('migration', '2026_12_06_000000_prefix_provider_index_names')->delete();
        $this->artisan('auth-manager:migrate')->assertSuccessful();

        // The name a later dropIndex(['requesting_client_id', 'created_at']) derives.
        $this->assertContains($prefixed, $this->indexNames());
        $this->assertNotContains($natural, $this->indexNames());
    }

    public function test_earlier_down_migrations_drop_either_name(): void
    {
        $schema = Schema::connection(Mount::EMBEDDED_CONNECTION);
        $schema->table('users', fn (Blueprint $table) => $table->renameIndex(self::PREFIX.'users_test_login_expiry_index', 'users_test_login_expiry_index'));
        $this->assertSame('users_test_login_expiry_index', $this->inProviderConnection(
            fn (): string => ProviderSchema::existingIndex('users', 'users_test_login_expiry_index')));
        $this->assertSame(self::PREFIX.'users_user_role_index', $this->inProviderConnection(
            fn (): string => ProviderSchema::existingIndex('users', 'users_user_role_index')));
    }

    public function test_long_names_are_shortened_deterministically_within_the_identifier_limit(): void
    {
        $long = ProviderSchema::prefixed('a_rather_long_host_prefix_auth_manager_', 'identity_tombstones_provider_subject_unique');
        $this->assertSame(ProviderSchema::MAX_IDENTIFIER_LENGTH, strlen($long));
        $this->assertStringStartsWith('a_rather_long_host_prefix_auth_manager_identity', $long);
        $this->assertSame($long, ProviderSchema::prefixed('a_rather_long_host_prefix_auth_manager_', 'identity_tombstones_provider_subject_unique'));
        $this->assertNotSame($long, ProviderSchema::prefixed('a_rather_long_host_prefix_auth_manager_', 'identity_tombstones_provider_subject_uniqu2'));
        $this->assertSame('users_subject_unique', ProviderSchema::prefixed('', 'users_subject_unique'));
        $this->assertSame(self::PREFIX.'users_subject_unique', ProviderSchema::prefixed(self::PREFIX, self::PREFIX.'users_subject_unique'));
    }

    /** Point the host and the provider at a new, empty SQLite database. */
    private function useNewDatabase(): void
    {
        $file = $this->workDirectory.'/shared-'.bin2hex(random_bytes(4)).'.sqlite';
        touch($file);
        config(['database.connections.host.database' => $file, 'database.connections.'.Mount::EMBEDDED_CONNECTION.'.database' => $file]);
        DB::purge('host');
        DB::purge(Mount::EMBEDDED_CONNECTION);
    }

    /**
     * @template T
     *
     * @param  callable(): T  $callback
     * @return T
     */
    private function inProviderConnection(callable $callback): mixed
    {
        $default = DB::getDefaultConnection();
        DB::setDefaultConnection(Mount::EMBEDDED_CONNECTION);
        try {
            return $callback();
        } finally {
            DB::setDefaultConnection($default);
        }
    }

    private function assertEveryProviderIndexIsPrefixed(): void
    {
        $unprefixed = [];
        foreach ($this->providerIndexes(true) as $table => $indexes) {
            foreach ($indexes as $index) {
                if (! str_starts_with($index, self::PREFIX)) {
                    $unprefixed[] = "{$table}: {$index}";
                }
            }
        }
        $this->assertSame([], $unprefixed, 'Every index on a provider table carries the provider prefix. Name explicit ones with ProviderSchema::name().');
    }

    /** @return array<string, list<string>> renameable indexes of each provider table, by unprefixed table name */
    private function providerIndexes(bool $all = false): array
    {
        $schema = Schema::connection(Mount::EMBEDDED_CONNECTION);
        $indexes = [];
        foreach ($schema->getTables() as $table) {
            if (! str_starts_with($table['name'], self::PREFIX)) {
                continue;
            }
            $name = substr($table['name'], strlen(self::PREFIX));
            foreach ($schema->getIndexes($name) as $index) {
                if (! $index['primary'] && ! str_starts_with($index['name'], 'sqlite_')
                    && ($all || str_starts_with($index['name'], self::PREFIX))) {
                    $indexes[$name][] = $index['name'];
                }
            }
        }

        return $indexes;
    }

    /**
     * @param  (callable(string): bool)|null  $filter
     * @return list<string>
     */
    private function indexNames(?callable $filter = null): array
    {
        $names = array_map(static fn (object $row): string => $row->name, DB::connection('host')
            ->select("select name from sqlite_master where type = 'index' and name not like 'sqlite_%' order by name"));

        return array_values($filter === null ? $names : array_filter($names, $filter));
    }
}
