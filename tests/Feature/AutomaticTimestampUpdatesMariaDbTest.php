<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use Illuminate\Database\Connection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\Group;
use Tests\TestCase;

/**
 * With explicit_defaults_for_timestamp off, MariaDB declares a table's first required TIMESTAMP
 * column ON UPDATE CURRENT_TIMESTAMP. SQLite has no such thing. Runs only in the MariaDB lane
 * (phpunit.mariadb.xml), against a throwaway server.
 */
#[Group('mariadb')]
class AutomaticTimestampUpdatesMariaDbTest extends TestCase
{
    private const string MIGRATION = 'migrations/2026_12_26_000000_stop_automatic_timestamp_updates.php';

    private const string EMBEDDED = 'embedded-provider';

    private const array COLUMNS = [
        'auth_two_factor_attempts' => 'expires_at',
        'access_invitations' => 'expires_at',
        'invitation_acceptance_codes' => 'expires_at',
        'directory_imports' => 'created_at',
        'test_login_tickets' => 'expires_at',
        'application_admissions' => 'admitted_at',
        'application_invite_code_redemptions' => 'redeemed_at',
        'api_grants' => 'expires_at',
    ];

    protected function setUp(): void
    {
        parent::setUp();

        $this->assertContains(DB::connection()->getDriverName(), ['mysql', 'mariadb']);
        $this->assertSame('auth_manager_ci', DB::connection()->getDatabaseName());
        $this->useImplicitDefaults(DB::connection());
        $this->artisan('migrate:fresh')->assertSuccessful();
    }

    /** A migration that adds a required TIMESTAMP column fails here: use dateTime() for it. */
    public function test_no_provider_column_moves_when_its_row_is_updated(): void
    {
        $this->assertSame([], $this->movingColumns());

        // Embedded in a host's database, behind the default prefix.
        $host = (array) config('database.connections.'.config('database.default'));
        config(['database.connections.'.self::EMBEDDED => ['prefix' => 'auth_manager_', 'prefix_indexes' => true] + $host]);
        DB::purge(self::EMBEDDED);
        $this->useImplicitDefaults(DB::connection(self::EMBEDDED));
        $this->artisan('migrate', ['--database' => self::EMBEDDED, '--force' => true])->assertSuccessful();
        $this->assertTrue(Schema::hasTable('auth_manager_access_invitations'));
        $this->assertSame([], $this->movingColumns());

        // The check would see one: this server adds the clause by itself.
        Schema::create('synthetic_probe', static function (Blueprint $table): void {
            $table->id();
            $table->timestamp('expires_at');
        });
        $this->assertSame(['synthetic_probe.expires_at'], $this->movingColumns());
    }

    public function test_only_the_automatic_update_is_removed_from_each_column(): void
    {
        $this->breakColumns();
        $before = $this->definitions();

        $this->migrate();

        $this->assertSame([], $this->movingColumns());
        // Everything else is as it was: types, nullability, defaults, column order, indexes and keys.
        $this->assertSame(str_replace(' ON UPDATE current_timestamp()', '', $before), $this->definitions());
    }

    public function test_stored_times_survive_the_migration_and_later_updates(): void
    {
        $this->breakColumns();
        $user = User::factory()->create();
        $expires = '2031-07-01 12:34:56';
        $invitation = $this->invitation($expires);
        $code = DB::table('invitation_acceptance_codes')->insertGetId(['access_invitation_id' => $invitation,
            'address_hash' => str_repeat('a', 64), 'code_hash' => str_repeat('b', 64), 'expires_at' => $expires]);
        $attempt = DB::table('auth_two_factor_attempts')->insertGetId(['user_id' => $user->id, 'token' => 'synthetic', 'code' => '', 'expires_at' => $expires]);
        $agent = (string) Str::uuid();
        DB::table('api_agents')->insert(['id' => $agent, 'name' => 'Synthetic', 'redirect_uris' => '[]']);
        $grant = (string) Str::uuid();
        DB::table('api_grants')->insert(['id' => $grant, 'user_id' => $user->id, 'client_id' => $agent, 'api' => 'records',
            'resource' => 'https://records.example.test/mcp', 'policy_hash' => str_repeat('c', 64), 'credential_version' => 0,
            'recovery_epoch' => 0, 'authentication' => '{}', 'redirect_uri' => 'https://client.example.test/callback',
            'challenge' => str_repeat('d', 43), 'code_hash' => str_repeat('e', 64), 'expires_at' => $expires]);
        $rows = [['access_invitations', $invitation, ['send_count' => 1]], ['invitation_acceptance_codes', $code, ['consumed_at' => now()]],
            ['auth_two_factor_attempts', $attempt, ['is_used' => true]], ['api_grants', $grant, ['refresh_hash' => str_repeat('f', 64)]]];
        $epochs = fn (): array => array_map(static fn (array $row): int => (int) DB::table($row[0])->where('id', $row[1])
            ->selectRaw('unix_timestamp(expires_at) as epoch')->value('epoch'), $rows);
        $stored = $epochs();
        $this->assertSame(array_fill(0, 4, strtotime($expires.' UTC')), $stored);

        // A session in another time zone, as a host's connection may have, moves nothing.
        DB::statement("set time_zone = '-07:00'");
        $this->migrate();
        DB::statement("set time_zone = '+00:00'");
        $this->assertSame($stored, $epochs());

        foreach ($rows as [$table, $id, $change]) {
            $this->assertSame(1, DB::table($table)->where('id', $id)->update($change), $table);
        }
        $this->assertSame($stored, $epochs());
    }

    public function test_sending_an_invitation_no_longer_expires_it(): void
    {
        Mail::fake();
        config(['mail.default' => 'smtp']);
        $application = RegisteredApplication::query()->create(['key' => 'synthetic-app', 'name' => 'Synthetic Application',
            'launch_url' => 'https://app.example.test', 'enabled' => true]);
        $send = function (string $email) use ($application): AccessInvitation {
            $issued = app(AccessInvitationService::class)->createForRegistration(Request::create('/'), $application, $email);
            $sent = $issued->invitation->fresh();
            $this->assertSame(1, $sent->send_count);

            return $sent;
        };

        $this->breakColumns();
        $this->assertFalse($send('before@example.test')->isPending(), 'The fault: sending set the expiry to now.');

        $this->migrate();
        $sent = $send('after@example.test');
        $this->assertTrue($sent->isPending());
        $this->assertTrue($sent->expires_at->isAfter(now()->addDay()));
    }

    public function test_an_interrupted_run_resumes_and_a_corrected_installation_is_not_altered(): void
    {
        $this->breakColumns();
        // As an interrupted run leaves it: the first columns done, the rest not.
        DB::statement('alter table auth_two_factor_attempts modify expires_at timestamp not null default current_timestamp');
        DB::statement('alter table access_invitations modify expires_at timestamp not null default current_timestamp');
        // Made DATETIME by another migration, and a table this installation lacks.
        DB::statement('alter table api_grants modify expires_at datetime not null');
        Schema::drop('directory_imports');

        $this->assertSame(4, $this->migrate());
        $this->assertSame([], $this->movingColumns());
        $this->assertSame('datetime', Schema::getColumnType('api_grants', 'expires_at'));

        $definitions = $this->definitions();
        $this->assertSame(0, $this->migrate());
        $this->assertSame($definitions, $this->definitions());
    }

    public function test_a_renamed_two_factor_table_is_corrected(): void
    {
        Schema::rename('auth_two_factor_attempts', 'synthetic_attempts');
        config(['bherila-auth.two_factor.table' => 'synthetic_attempts']);
        DB::statement('alter table synthetic_attempts modify expires_at timestamp not null default current_timestamp on update current_timestamp');

        $this->assertSame(1, $this->migrate());
        $this->assertSame([], $this->movingColumns());
    }

    /** The engine refuses ALGORITHM=INSTANT for a change that reads, copies or rebuilds the rows. */
    public function test_the_change_is_to_the_definition_only(): void
    {
        $this->breakColumns();
        $this->invitation('2031-07-01 12:34:56');

        DB::statement('alter table access_invitations modify expires_at timestamp not null default current_timestamp, algorithm=instant');

        $this->assertNotContains('access_invitations.expires_at', $this->movingColumns());
    }

    private function useImplicitDefaults(Connection $connection): void
    {
        // Off and read-only before MariaDB 10.10's change of default; on, and settable, in later ones.
        if ((int) $connection->scalar('select @@explicit_defaults_for_timestamp') === 1) {
            $connection->statement('set session explicit_defaults_for_timestamp = off');
        }
    }

    /** Each column as a server with the setting off created it, spelled out so no server default matters. */
    private function breakColumns(): void
    {
        foreach (self::COLUMNS as $table => $column) {
            DB::statement("alter table {$table} modify {$column} timestamp not null default current_timestamp on update current_timestamp");
        }
        $this->assertCount(count(self::COLUMNS), $this->movingColumns());
    }

    /** @return int how many tables it altered */
    private function migrate(): int
    {
        DB::flushQueryLog();
        DB::enableQueryLog();
        (require database_path(self::MIGRATION))->up();
        DB::disableQueryLog();

        return count(array_filter(DB::getQueryLog(), static fn (array $query): bool => str_starts_with($query['query'], 'alter ')));
    }

    /** @return list<string> */
    private function movingColumns(): array
    {
        return array_column(DB::select("select concat(table_name, '.', column_name) as name from information_schema.columns
            where table_schema = database() and extra like '%on update%' order by name"), 'name');
    }

    /** @return array<string, string> */
    private function definitions(): array
    {
        $definitions = [];
        foreach (array_keys(self::COLUMNS) as $table) {
            if (Schema::hasTable($table)) {
                $definitions[$table] = ((array) DB::selectOne("show create table {$table}"))['Create Table'];
            }
        }

        return $definitions;
    }

    private function invitation(string $expires): int
    {
        return DB::table('access_invitations')->insertGetId(['application' => 'synthetic-app', 'email' => 'person@example.test',
            'email_normalized' => 'person@example.test', 'token_hash' => str_repeat('0', 64), 'inviter_credential_version' => 0,
            'access' => '{}', 'expires_at' => $expires]);
    }
}
