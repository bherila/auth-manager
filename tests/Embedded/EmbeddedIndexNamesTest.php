<?php

namespace Tests\Embedded;

use ArrayObject;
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
    private const CREATED_AFTER_THE_RENAME = ['provider_impersonations', 'identity_providers', 'sign_in_rules',
        'sign_in_rule_domains', 'linked_identities', 'emergency_access_designations'];

    /**
     * Index names an earlier release let Laravel generate, spelled out since because the default
     * prefix takes them past MySQL's 64 characters (ProviderSchema::generated()). Embedded they are shortened.
     */
    private const SPELLED_OUT = [
        'identity_tombstones_provider_purged_at_purge_after_index',
        'registered_application_clients_oauth_client_id_unique',
        'access_invitations_requesting_client_id_created_at_index',
    ];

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
        $spelledOut = [];
        foreach (self::SPELLED_OUT as $name) {
            $spelledOut[ProviderSchema::prefixedGenerated(self::PREFIX, $name)] = $name;
        }
        // As an earlier release left them: explicit names unprefixed, and generated names too
        // where the host's connection did not set `prefix_indexes`.
        foreach ($this->providerIndexes() as $table => $indexes) {
            if (in_array($table, self::CREATED_AFTER_THE_RENAME, true)) {
                continue;
            }
            foreach ($indexes as $index) {
                $earlier = $spelledOut[$index] ?? substr($index, strlen(self::PREFIX));
                $schema->table($table, fn (Blueprint $blueprint) => $blueprint->renameIndex($index, $earlier));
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
        // A generated name spelled out since takes the shortened name a fresh install gives it.
        foreach (self::SPELLED_OUT as $name) {
            $this->assertContains(ProviderSchema::prefixedGenerated(self::PREFIX, $name), $after);
        }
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
        $this->assertContains('access_invitations_application_created_at_index', $names);
        $this->assertContains(self::PREFIX.'provider_remembered_logins_guard_user', $names);
    }

    public function test_an_upgrade_with_a_prefix_a_table_name_starts_with_renames_its_generated_index(): void
    {
        $this->useNewDatabase();
        config(['database.connections.'.Mount::EMBEDDED_CONNECTION.'.prefix' => 'access_']);
        DB::purge(Mount::EMBEDDED_CONNECTION);
        $this->artisan('auth-manager:migrate')->assertSuccessful();
        // A name Laravel generates, and one spelled out since through ProviderSchema::generated().
        $natural = ['access_invitations_application_created_at_index', 'access_invitations_requesting_client_id_created_at_index'];
        $prefixed = array_map(static fn (string $name): string => 'access_'.$name, $natural);
        foreach ($prefixed as $name) {
            $this->assertContains($name, $this->indexNames());
        }

        // As an earlier release left them, before generated names carried the prefix.
        foreach ($natural as $i => $name) {
            Schema::connection(Mount::EMBEDDED_CONNECTION)->table('access_invitations', fn (Blueprint $table) => $table->renameIndex($prefixed[$i], $name));
        }
        DB::connection(Mount::EMBEDDED_CONNECTION)->table('migrations')->where('migration', '2026_12_06_000000_prefix_provider_index_names')->delete();
        $this->artisan('auth-manager:migrate')->assertSuccessful();

        // The names a later dropIndex([...columns]) derives, and generated() gives.
        foreach ($natural as $i => $name) {
            $this->assertContains($prefixed[$i], $this->indexNames());
            $this->assertNotContains($name, $this->indexNames());
        }
        $this->assertSame($prefixed[1], $this->inProviderConnection(
            fn (): string => ProviderSchema::existingIndex('access_invitations', $natural[1]),
        ));
    }

    /**
     * A prefix the provider's table names start with: the host's own `access_invitations` and its
     * generated index sit beside the provider's `access_access_invitations` and its prefixed one.
     */
    public function test_a_prefix_a_table_name_starts_with_still_prefixes_spelled_out_generated_names(): void
    {
        $this->useNewDatabase();
        Schema::connection('host')->create('access_invitations', function (Blueprint $table): void {
            $table->id();
            $table->string('application');
            $table->uuid('requesting_client_id')->nullable();
            $table->timestamps();
            $table->index(['application', 'created_at']);
            $table->index(['requesting_client_id', 'created_at']);
        });
        $host = ['access_invitations_application_created_at_index', 'access_invitations_requesting_client_id_created_at_index'];
        config(['database.connections.'.Mount::EMBEDDED_CONNECTION.'.prefix' => 'access_']);
        DB::purge(Mount::EMBEDDED_CONNECTION);

        $this->artisan('auth-manager:migrate')->assertSuccessful();

        $names = $this->indexNames();
        foreach ($host as $name) {
            $this->assertContains($name, $names);
            $this->assertContains('access_'.$name, $names);
        }
        $hostIndexes = array_filter(Schema::connection('host')->getIndexes('access_invitations'), static fn (array $index): bool => ! $index['primary']);
        $this->assertSame($host, array_column($hostIndexes, 'name'));
    }

    public function test_earlier_down_migrations_drop_either_name(): void
    {
        $schema = Schema::connection(Mount::EMBEDDED_CONNECTION);
        $schema->table('users', fn (Blueprint $table) => $table->renameIndex(self::PREFIX.'users_test_login_expiry_index', 'users_test_login_expiry_index'));
        $this->assertSame('users_test_login_expiry_index', $this->inProviderConnection(
            fn (): string => ProviderSchema::existingIndex('users', 'users_test_login_expiry_index')));
        $this->assertSame(self::PREFIX.'users_user_role_index', $this->inProviderConnection(
            fn (): string => ProviderSchema::existingIndex('users', 'users_user_role_index')));

        // A spelled-out generated name: shortened as a fresh install now creates it, and as
        // `prefix_indexes` generated it before, unshortened, and bare.
        $generated = 'access_invitations_requesting_client_id_created_at_index';
        $resolve = fn (): string => $this->inProviderConnection(fn (): string => ProviderSchema::existingIndex('access_invitations', $generated));
        $this->assertSame(ProviderSchema::prefixedGenerated(self::PREFIX, $generated), $resolve());
        foreach ([self::PREFIX.$generated, $generated] as $earlier) {
            $schema->table('access_invitations', fn (Blueprint $table) => $table->renameIndex($resolve(), $earlier));
            $this->assertSame($earlier, $resolve());
        }
    }

    /**
     * MySQL and MariaDB refuse an identifier longer than 64 characters. Every index, unique and
     * foreign key name a fresh install gives, generated or spelled out, fits behind the default
     * prefix with `prefix_indexes` (MySQL's default, and forced here on SQLite). Names do not
     * depend on the engine, so SQLite sees exactly the names MySQL would be asked for.
     */
    public function test_every_name_a_fresh_install_gives_fits_mysqls_identifier_limit(): void
    {
        $this->assertSame(self::PREFIX, config('auth-manager-embedded.database.table_prefix'));
        $this->assertTrue(config('database.connections.'.Mount::EMBEDDED_CONNECTION.'.prefix_indexes'));

        $names = $this->recordNames(function (): void {
            $this->useNewDatabase();
            $this->artisan('auth-manager:migrate')->assertSuccessful();
        });

        $this->assertGreaterThan(100, count($names));
        $tooLong = array_filter($names, static fn (string $name): bool => strlen($name) > ProviderSchema::MAX_IDENTIFIER_LENGTH);
        $this->assertSame(
            [],
            array_values($tooLong),
            'Spell out a generated name too long for MySQL behind the default prefix: ProviderSchema::generated(<the generated name>).',
        );
    }

    /** The guard itself: a generated name too long behind the prefix is caught, a spelled-out one is not. */
    public function test_the_name_guard_catches_a_generated_name_too_long_behind_the_prefix(): void
    {
        $generated = 'application_invite_code_holds_registered_application_id_foreign';
        $create = fn (?string $name) => fn () => Schema::connection(Mount::EMBEDDED_CONNECTION)->create('application_invite_code_holds', function (Blueprint $table) use ($name): void {
            $table->id();
            $table->foreignId('registered_application_id')->constrained('registered_applications', indexName: $name);
        });

        $this->assertContains(self::PREFIX.$generated, $this->recordNames($create(null)));
        Schema::connection(Mount::EMBEDDED_CONNECTION)->drop('application_invite_code_holds');
        $spelledOut = $this->inProviderConnection(fn (): string => ProviderSchema::generated($generated));
        $this->assertSame([$spelledOut], $this->recordNames($create($spelledOut)));
        $this->assertSame(ProviderSchema::MAX_IDENTIFIER_LENGTH, strlen($spelledOut));
    }

    /**
     * Embedded on MySQL with `prefix_indexes`, an earlier release created identity_tombstones and
     * then failed on its index name, leaving the table without indexes and the migration unrecorded.
     */
    public function test_a_rerun_rebuilds_the_empty_tombstones_table_an_earlier_failure_left(): void
    {
        $schema = Schema::connection(Mount::EMBEDDED_CONNECTION);
        $schema->drop('identity_tombstone_clients');
        $schema->drop('identity_tombstones');
        $schema->create('identity_tombstones', function (Blueprint $table): void {
            $table->id();
            $table->uuid('public_id');
            $table->unsignedBigInteger('subject');
            $table->dateTime('tombstoned_at');
            $table->dateTime('purge_after');
            $table->dateTime('provider_purged_at')->nullable();
            $table->string('purge_reason', 32)->nullable();
            $table->json('unacknowledged_clients')->nullable();
            $table->timestamps();
        });
        $migrations = DB::connection(Mount::EMBEDDED_CONNECTION)->table('migrations');
        $migrations->clone()->where('migration', '2026_08_26_120000_create_identity_tombstones')->delete();

        $this->artisan('auth-manager:migrate')->assertSuccessful();

        $this->assertTrue($schema->hasIndex('identity_tombstones', ['provider_purged_at', 'purge_after']));
        $this->assertTrue($schema->hasIndex('identity_tombstones', ['subject'], 'unique'));
        $this->assertTrue($schema->hasIndex('identity_tombstones', ['public_id'], 'unique'));
        $this->assertTrue($schema->hasTable('identity_tombstone_clients'));

        // A table in use is never dropped.
        $index = ProviderSchema::prefixedGenerated(self::PREFIX, 'identity_tombstones_provider_purged_at_purge_after_index');
        $schema->table('identity_tombstones', fn (Blueprint $table) => $table->dropIndex($index));
        $migrations->clone()->where('migration', '2026_08_26_120000_create_identity_tombstones')->delete();
        $this->expectExceptionMessage('identity_tombstones exists without its indexes and is in use');
        $this->artisan('auth-manager:migrate')->run();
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

    /**
     * Every index, unique and foreign key name the schema builder is asked for while `$callback`
     * runs, on any table (NameRecordingBlueprint).
     *
     * @return list<string>
     */
    private function recordNames(callable $callback): array
    {
        $names = new ArrayObject;
        $this->app->bind(Blueprint::class, static fn ($app, array $parameters): Blueprint => new NameRecordingBlueprint($names, ...$parameters));

        try {
            $callback();
        } finally {
            $this->app->offsetUnset(Blueprint::class);
        }

        return array_values($names->getArrayCopy());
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
