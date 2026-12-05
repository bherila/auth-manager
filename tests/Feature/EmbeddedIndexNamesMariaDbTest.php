<?php

namespace Tests\Feature;

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Group;
use Tests\TestCase;

/**
 * A synthetic embedded installation on MariaDB: the provider's migrations on a connection with
 * the default table prefix and `prefix_indexes` (MySQL's default), beside a host's own unprefixed
 * schema in the same database. MariaDB refuses identifiers over 64 characters, which SQLite never
 * does, and foreign key names are database-wide.
 */
#[Group('mariadb')]
class EmbeddedIndexNamesMariaDbTest extends TestCase
{
    private const CONNECTION = 'embedded-provider';

    private const PREFIX = 'auth_manager_';

    protected function setUp(): void
    {
        parent::setUp();
        $this->assertContains(DB::connection()->getDriverName(), ['mysql', 'mariadb']);
        $this->assertSame('auth_manager_ci', DB::connection()->getDatabaseName());
        $this->assertSame(self::PREFIX, config('auth-manager-embedded.database.table_prefix'));

        // The host's schema, unprefixed; it happens to use the provider's own table names.
        $this->artisan('migrate:fresh')->assertSuccessful();

        $host = (array) config('database.connections.'.config('database.default'));
        config(['database.connections.'.self::CONNECTION => ['prefix' => self::PREFIX, 'prefix_indexes' => true] + $host]);
        DB::purge(self::CONNECTION);
    }

    public function test_a_fresh_embedded_install_migrates_and_its_down_migrations_find_the_names(): void
    {
        // The failure an earlier release met: Laravel's generated name behind the prefix.
        try {
            Schema::connection(self::CONNECTION)->create('access_invitations', function (Blueprint $table): void {
                $table->id();
                $table->uuid('requesting_client_id')->nullable();
                $table->timestamp('created_at')->nullable();
                $table->index(['requesting_client_id', 'created_at']);
            });
            $this->fail('MariaDB accepted a 69-character index name.');
        } catch (QueryException $exception) {
            $this->assertStringContainsString('too long', $exception->getMessage());
        }
        Schema::connection(self::CONNECTION)->dropIfExists('access_invitations');

        $this->artisan('migrate', ['--database' => self::CONNECTION, '--force' => true])->assertSuccessful();

        $names = [];
        foreach ($this->providerTables() as $table) {
            foreach (Schema::getIndexes($table) as $index) {
                if (! $index['primary']) {
                    $names[] = $index['name'];
                }
            }
            foreach (Schema::getForeignKeys($table) as $foreignKey) {
                $names[] = $foreignKey['name'];
            }
        }
        $this->assertGreaterThan(50, count($names));
        $unfit = static fn (string $name): bool => ! str_starts_with($name, self::PREFIX) || strlen($name) > ProviderSchema::MAX_IDENTIFIER_LENGTH;
        $this->assertSame([], array_values(array_filter($names, $unfit)));
        $this->assertContains(
            ProviderSchema::prefixedGenerated(self::PREFIX, 'registered_application_clients_registered_application_id_foreign'),
            array_column(Schema::getForeignKeys(self::PREFIX.'registered_application_clients'), 'name'),
        );
        $this->assertContains(
            ProviderSchema::prefixedGenerated(self::PREFIX, 'access_invitations_requesting_client_id_created_at_index'),
            array_column(Schema::getIndexes(self::PREFIX.'access_invitations'), 'name'),
        );
        // The host's own tables are untouched.
        $this->assertTrue(Schema::hasIndex('access_invitations', 'access_invitations_requesting_client_id_created_at_index'));

        // Each down() back to the first spelled-out name it drops finds the name a fresh install gave.
        $steps = DB::connection(self::CONNECTION)->table('migrations')->where('migration', '>=', '2026_10_12_000000')->count();
        $this->artisan('migrate:rollback', ['--database' => self::CONNECTION, '--step' => $steps, '--force' => true])->assertSuccessful();
        $this->assertFalse(Schema::hasColumn(self::PREFIX.'access_invitations', 'requesting_client_id'));
        $this->assertFalse(Schema::hasTable(self::PREFIX.'application_identity_registrations'));
        $this->assertFalse(Schema::hasTable(self::PREFIX.'invitation_acceptance_codes'));
    }

    public function test_a_rerun_resumes_an_install_an_earlier_failure_stopped(): void
    {
        $this->artisan('migrate', ['--database' => self::CONNECTION, '--force' => true])->assertSuccessful();
        $schema = Schema::connection(self::CONNECTION);
        $schema->drop('identity_tombstone_clients');
        $schema->drop('identity_tombstones');

        // As an earlier release ran 2026_08_26_120000: MariaDB keeps the table it created first.
        try {
            $schema->create('identity_tombstones', function (Blueprint $table): void {
                $table->id();
                $table->uuid('public_id')->unique();
                $table->unsignedBigInteger('subject')->unique();
                $table->dateTime('tombstoned_at');
                $table->dateTime('purge_after');
                $table->dateTime('provider_purged_at')->nullable();
                $table->string('purge_reason', 32)->nullable();
                $table->json('unacknowledged_clients')->nullable();
                $table->timestamps();
                $table->index(['provider_purged_at', 'purge_after']);
            });
            $this->fail('MariaDB accepted a 69-character index name.');
        } catch (QueryException $exception) {
            $this->assertStringContainsString('too long', $exception->getMessage());
        }
        $this->assertTrue($schema->hasTable('identity_tombstones'));
        $this->assertFalse($schema->hasIndex('identity_tombstones', ['subject'], 'unique'));
        DB::connection(self::CONNECTION)->table('migrations')->where('migration', '2026_08_26_120000_create_identity_tombstones')->delete();

        $this->artisan('migrate', ['--database' => self::CONNECTION, '--force' => true])->assertSuccessful();

        $this->assertTrue($schema->hasIndex('identity_tombstones', ProviderSchema::prefixedGenerated(self::PREFIX, 'identity_tombstones_provider_purged_at_purge_after_index')));
        $this->assertTrue($schema->hasIndex('identity_tombstones', ['subject'], 'unique'));
        $this->assertTrue($schema->hasIndex('identity_tombstones', ['public_id'], 'unique'));
        $this->assertContains(
            ProviderSchema::prefixedGenerated(self::PREFIX, 'identity_tombstone_clients_identity_tombstone_id_foreign'),
            array_column($schema->getForeignKeys('identity_tombstone_clients'), 'name'),
        );
    }

    /** @return list<string> the provider's tables, by full name */
    private function providerTables(): array
    {
        $tables = array_filter(Schema::getTableListing(schemaQualified: false), static fn (string $table): bool => str_starts_with($table, self::PREFIX));
        sort($tables);

        return array_values($tables);
    }
}
