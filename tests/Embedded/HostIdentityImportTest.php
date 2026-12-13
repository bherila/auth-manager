<?php

namespace Tests\Embedded;

use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\User as ProviderUser;
use BWH\AuthManager\Services\HostIdentityImport\HostIdentityImport;
use BWH\AuthManager\Services\IdentityCopy\TableSequence;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Laravel\Passport\ClientRepository;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;

/**
 * auth-manager:import-host-identities against a synthetic host whose `users` table, passkeys
 * and ownership ledger sit beside the provider's prefixed tables in one SQLite database.
 */
class HostIdentityImportTest extends EmbeddedTestCase
{
    private const PASSWORD = 'correct horse battery staple';

    private const PROVIDER = 'example-accounts';

    private const RP_ID = 'app.example.test';

    private int $people = 0;

    protected function setUp(): void
    {
        parent::setUp();

        // The host's own accounts, credentials and ownership ledger, as a host migration makes them.
        Schema::drop('users');
        Schema::create('users', static function (Blueprint $table): void {
            $table->id();
            $table->string('name');
            $table->string('email');
            $table->timestamp('email_verified_at')->nullable();
            $table->string('password');
            $table->boolean('is_disabled')->default(false);
            $table->boolean('force_change_pw')->default(false);
            $table->string('oauth_provider')->nullable();
            $table->string('oauth_subject')->nullable();
            $table->timestamp('deleted_at')->nullable();
            $table->timestamps();
        });
        Schema::create('auth_passkeys', static function (Blueprint $table): void {
            $table->id();
            $table->foreignId('user_id')->constrained()->cascadeOnDelete();
            $table->string('credential_id', 2048);
            $table->string('credential_id_hash', 64)->nullable()->unique();
            $table->text('public_key');
            $table->unsignedBigInteger('counter')->default(0);
            $table->string('rp_id')->nullable();
            $table->string('name')->default('Passkey');
            $table->json('transports')->nullable();
            $table->timestamps();
        });
        $this->createLedger('local_identity_migrations');

        [$id, $secret] = app(EmbeddedContext::class)->run(function (): array {
            $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Example Host', [self::CALLBACK]);

            return [(string) $client->getKey(), (string) $client->plain_secret];
        });
        // The host's relying-party settings. Inside the context, bherila-auth is the provider's.
        config([
            'auth.sign_in' => 'embedded',
            'auth-manager-embedded.host_import.table' => 'users',
            'bherila-auth.oauth_client.client_id' => $id,
            'bherila-auth.oauth_client.client_secret' => $secret,
            'bherila-auth.oauth_client.base_url' => self::HOST.'/auth',
            'bherila-auth.oauth_client.redirect_uri' => self::CALLBACK,
            'bherila-auth.oauth_client.provider' => self::PROVIDER,
            'bherila-auth.passkeys.table' => 'auth_passkeys',
            'auth-manager.sign_in.code_after_password' => true,
            'auth-manager.sign_in.code_only' => false,
        ]);
    }

    public function test_provider_commands_read_the_host_configuration_and_connection_through_the_context(): void
    {
        $context = app(EmbeddedContext::class);
        $this->assertSame(self::PROVIDER, $context->hostConfig('bherila-auth.oauth_client.provider'));
        $this->assertSame('host', $context->hostConnection());

        $context->run(function () use ($context): void {
            $this->assertNotSame(self::PROVIDER, config('bherila-auth.oauth_client.provider'));
            $this->assertSame(self::PROVIDER, $context->hostConfig('bherila-auth.oauth_client.provider'));
            $this->assertSame(self::PROVIDER, $context->hostConfig('bherila-auth')['oauth_client']['provider']);
            $this->assertSame('fallback', $context->hostConfig('bherila-auth.no_such_key', 'fallback'));
            $this->assertSame('auth-manager', DB::getDefaultConnection());
            $this->assertSame('host', $context->hostConnection());
        });
    }

    public function test_dry_run_is_deterministic_and_changes_no_accounts_credentials_bindings_or_sequence(): void
    {
        $id = $this->hostUser();
        $before = (array) DB::table('users')->find($id);
        $sequence = new TableSequence(DB::connection('auth-manager'));
        $floor = $sequence->next('users');

        $first = $this->import(false);
        $this->assertSame($first, $this->import(false));
        $this->assertSame('ready', $first['accounts'][0]['status']);
        $this->assertSame('new_identity', $first['accounts'][0]['reason']);
        $this->assertFalse($first['failed']);
        $this->assertSame($before, (array) DB::table('users')->find($id));
        $this->assertNothingImported();
        $this->assertSame($floor, $sequence->next('users'));

        $this->artisan('auth-manager:import-host-identities', ['--json' => true])
            ->expectsOutputToContain('"status":"ready"')
            ->doesntExpectOutputToContain((string) $before['password'])
            ->doesntExpectOutputToContain((string) $before['email'])
            ->assertSuccessful();
        $this->artisan('auth-manager:import-host-identities')
            ->expectsOutputToContain('Dry run: no account, credential, binding or sequence was changed.')
            ->assertSuccessful();
        $this->assertSame($before, (array) DB::table('users')->find($id));
        $this->assertNothingImported();
    }

    public function test_apply_preserves_password_and_host_columns_binds_exact_subject_and_resumes_without_overwrites(): void
    {
        $id = $this->hostUser();
        $before = (array) DB::table('users')->find($id);

        $report = $this->import(true);

        $this->assertSame('migrated', $report['accounts'][0]['status']);
        $this->assertSame('created_and_bound', $report['accounts'][0]['reason']);
        $this->assertDatabaseHas('auth_manager_users', [
            'id' => $id, 'subject' => (string) $id, 'email' => $before['email'], 'name' => $before['name'],
            'password' => $before['password'], 'email_verified_at' => $before['email_verified_at'],
            'user_role' => 'user', 'disabled_at' => null, 'remember_token' => null, 'deleted_at' => null,
        ]);
        $this->assertDatabaseHas('users', ['id' => $id, 'oauth_provider' => self::PROVIDER, 'oauth_subject' => (string) $id]);
        $after = (array) DB::table('users')->find($id);
        unset($after['oauth_provider'], $after['oauth_subject'], $before['oauth_provider'], $before['oauth_subject']);
        $this->assertSame($before, $after);
        $this->assertDatabaseHas('auth_manager_oauth_client_grants', ['subject' => $id, 'direct' => true]);
        $this->assertDatabaseHas('auth_manager_auth_audit_log', ['user_id' => $id, 'event' => 'local_identity_imported', 'auth_method' => 'console']);
        $this->assertDatabaseHas('local_identity_migrations', ['user_id' => $id, 'provider' => self::PROVIDER, 'subject' => (string) $id, 'passkeys_copied' => 0]);
        $this->assertTrue(app(EmbeddedContext::class)->run(fn (): bool => ProviderUser::findOrFail($id)->providerSubject() === (string) $id));

        // Provider decisions after migration are authoritative and never undone by a rerun.
        DB::table('auth_manager_users')->where('id', $id)->update(['disabled_at' => now(), 'password' => 'provider-changed-hash']);
        DB::table('auth_manager_oauth_client_grants')->delete();
        $again = $this->import(true);
        $this->assertSame('unchanged', $again['accounts'][0]['status']);
        $this->assertSame('checkpoint_verified', $again['accounts'][0]['reason']);
        $this->assertDatabaseCount('auth_manager_users', 1);
        $this->assertDatabaseCount('local_identity_migrations', 1);
        $this->assertDatabaseCount('auth_manager_auth_audit_log', 1);
        $this->assertDatabaseCount('auth_manager_oauth_client_grants', 0);
        $this->assertDatabaseHas('auth_manager_users', ['password' => 'provider-changed-hash']);

        // A changed source credential is a conflict, never a silent overwrite.
        DB::table('users')->where('id', $id)->update(['password' => password_hash('another passphrase', PASSWORD_BCRYPT, ['cost' => 4])]);
        $changed = $this->import(true);
        $this->assertTrue($changed['failed']);
        $this->assertSame('checkpoint_mismatch', $changed['accounts'][0]['reason']);
        $this->assertDatabaseHas('auth_manager_users', ['password' => 'provider-changed-hash']);
    }

    public function test_the_command_applies_inside_the_provider_context(): void
    {
        $id = $this->hostUser();

        $this->artisan('auth-manager:import-host-identities', ['--apply' => true])
            ->expectsOutputToContain('Apply: completed accounts are committed separately.')
            ->assertSuccessful();

        $this->assertDatabaseHas('users', ['id' => $id, 'oauth_provider' => self::PROVIDER, 'oauth_subject' => (string) $id]);
        $this->assertDatabaseHas('auth_manager_users', ['id' => $id]);
        $this->assertSame('host', DB::getDefaultConnection());
    }

    public function test_disabled_and_deleted_accounts_keep_their_host_state_and_receive_disabled_provider_accounts_without_grants(): void
    {
        $disabled = $this->hostUser(['is_disabled' => true]);
        $deleted = $this->hostUser(['deleted_at' => '2026-03-04 05:06:07']);

        $report = $this->import(true);

        $this->assertSame(['migrated_disabled', 'migrated_disabled'], array_column($report['accounts'], 'status'));
        $this->assertSame([['disabled'], ['deleted']], array_column($report['accounts'], 'disabled_reasons'));
        foreach ([$disabled, $deleted] as $id) {
            $this->assertNotNull(DB::table('auth_manager_users')->where('id', $id)->value('disabled_at'));
        }
        $this->assertDatabaseCount('auth_manager_oauth_client_grants', 0);
        $this->assertDatabaseHas('users', ['id' => $disabled, 'is_disabled' => true]);
        $this->assertDatabaseHas('users', ['id' => $deleted, 'deleted_at' => '2026-03-04 05:06:07']);
        $this->assertDatabaseHas('auth_manager_users', ['id' => $deleted, 'deleted_at' => '2026-03-04 05:06:07']);
        $this->assertSame(1, DB::table('auth_manager_users')->whereNotNull('deleted_at')->count());
    }

    public function test_an_incomplete_local_password_change_requires_local_recovery_before_migration(): void
    {
        $id = $this->hostUser(['force_change_pw' => true]);
        foreach ([false, true] as $apply) {
            $report = $this->import($apply);
            $this->assertTrue($report['failed']);
            $this->assertSame('unsupported', $report['accounts'][0]['status']);
            $this->assertSame('local_password_change_required', $report['accounts'][0]['reason']);
        }
        $this->assertNothingImported();
        $this->assertNull(DB::table('users')->where('id', $id)->value('oauth_subject'));
    }

    public function test_conflicts_are_never_adopted_by_email_or_subject_and_other_accounts_can_resume(): void
    {
        $byId = $this->hostUser();
        $byEmail = $this->hostUser();
        $bound = $this->hostUser(['oauth_provider' => self::PROVIDER, 'oauth_subject' => '77']);
        $retired = $this->hostUser();
        $good = $this->hostUser();
        $email = (string) DB::table('users')->where('id', $byEmail)->value('email');
        app(EmbeddedContext::class)->run(function () use ($byId, $email): void {
            ProviderUser::factory()->create(['id' => $byId, 'email' => 'someone-else@example.test']);
            ProviderUser::factory()->create(['id' => 50, 'email' => Str::upper($email)]);
        });
        // A subject a deleted provider identity held is never issued again.
        DB::table('auth_manager_identity_tombstones')->insert([
            'public_id' => (string) Str::uuid(), 'subject' => $retired, 'provider_subject' => (string) $retired,
            'tombstoned_at' => now(), 'purge_after' => now()->addDay(), 'created_at' => now(), 'updated_at' => now(),
        ]);

        $report = $this->import(true);
        $this->assertTrue($report['failed']);
        $this->assertSame(['conflict', 'conflict', 'conflict', 'conflict', 'migrated'], array_column($report['accounts'], 'status'));
        $this->assertSame(
            ['provider_subject_occupied', 'email_occupied_or_ambiguous', 'binding_without_checkpoint', 'provider_subject_retired', 'created_and_bound'],
            array_column($report['accounts'], 'reason'),
        );
        $this->assertNull(DB::table('users')->where('id', $byId)->value('oauth_subject'));
        $this->assertNull(DB::table('users')->where('id', $byEmail)->value('oauth_subject'));
        $this->assertNull(DB::table('users')->where('id', $retired)->value('oauth_subject'));
        $this->assertSame('77', DB::table('users')->where('id', $bound)->value('oauth_subject'));
        $this->assertSame((string) $good, DB::table('users')->where('id', $good)->value('oauth_subject'));
        $this->assertSame(1, DB::table('local_identity_migrations')->count());
        $this->assertSame('unchanged', $this->import(true, [$good])['accounts'][0]['status']);

        DB::table('local_identity_migrations')->where('user_id', $good)->update(['subject' => '50']);
        $this->assertSame('checkpoint_mismatch', $this->import(true, [$good])['accounts'][0]['reason']);
    }

    public function test_unicode_host_address_includes_unselected_accounts_in_the_ambiguity_check(): void
    {
        $first = $this->hostUser(['email' => 'ÉLAN@example.test']);
        $this->assertSame('new_identity', $this->import(false)['accounts'][0]['reason']);

        $this->hostUser(['email' => 'élan@EXAMPLE.test']);
        $this->assertSame('email_occupied_or_ambiguous', $this->import(true, [$first])['accounts'][0]['reason']);
        $this->assertSame(['email_occupied_or_ambiguous', 'email_occupied_or_ambiguous'], array_column($this->import(false)['accounts'], 'reason'));
        $this->assertNothingImported();
    }

    public function test_unicode_host_address_is_copied_with_its_directory_key(): void
    {
        $id = $this->hostUser(['email' => 'ÉLAN@example.test']);
        $this->assertFalse($this->import(true)['failed']);
        $this->assertDatabaseHas('users', ['id' => $id, 'email_key' => 'élan@example.test'], 'auth-manager');
    }

    public function test_a_second_host_account_with_the_same_address_is_ambiguous(): void
    {
        $this->hostUser(['email' => 'shared@example.test']);
        $this->hostUser(['email' => 'Shared@example.test']);

        $report = $this->import(true);

        $this->assertSame(['email_occupied_or_ambiguous', 'email_occupied_or_ambiguous'], array_column($report['accounts'], 'reason'));
        $this->assertNothingImported();
    }

    public function test_passkeys_require_explicit_compatibility_and_keep_subject_handle_counter_and_source_credential(): void
    {
        $id = $this->hostUser();
        $key = $this->hostPasskey($id, 'credential-one', ['counter' => 29, 'name' => 'Existing device']);
        $before = (array) DB::table('auth_passkeys')->find($key);

        $this->assertSame('passkey_decision_required', $this->import(false)['accounts'][0]['reason']);
        $this->assertSame('passkey_origin_or_rp_incompatible', $this->import(false, copyPasskeys: true, rpId: 'other.example.test', origin: self::HOST)['accounts'][0]['reason']);
        $this->assertSame('passkey_origin_or_rp_incompatible', $this->import(false, copyPasskeys: true, rpId: self::RP_ID, origin: 'https://other.example.test')['accounts'][0]['reason']);
        $this->assertSame('passkey_origin_or_rp_incompatible', $this->import(false, copyPasskeys: true)['accounts'][0]['reason']);
        config(['auth-manager-embedded.overlay.bherila-auth.passkeys.user_verification' => 'discouraged']);
        $this->assertSame('passkey_origin_or_rp_incompatible', $this->import(false, copyPasskeys: true, rpId: self::RP_ID, origin: self::HOST)['accounts'][0]['reason']);
        config(['auth-manager-embedded.overlay.bherila-auth.passkeys.user_verification' => 'preferred']);
        config(['auth-manager-embedded.overlay.bherila-auth.passkeys.allowed_origins' => ['https://additional.example.test']]);
        $this->assertSame('passkey_origin_or_rp_incompatible', $this->import(false, copyPasskeys: true, rpId: self::RP_ID, origin: self::HOST)['accounts'][0]['reason']);
        config(['auth-manager-embedded.overlay.bherila-auth.passkeys.allowed_origins' => []]);
        $this->assertNothingImported();

        $plan = $this->import(false, copyPasskeys: true, rpId: self::RP_ID, origin: self::HOST);
        $this->assertSame(['ready', 'new_identity', 1], [$plan['accounts'][0]['status'], $plan['accounts'][0]['reason'], $plan['accounts'][0]['passkeys']]);
        $this->assertNothingImported();

        $report = $this->import(true, copyPasskeys: true, rpId: self::RP_ID, origin: self::HOST);
        $this->assertSame('migrated', $report['accounts'][0]['status']);
        $this->assertSame(1, $report['accounts'][0]['passkeys']);
        $this->assertDatabaseHas('auth_manager_webauthn_credentials', [
            'user_id' => $id, 'credential_id' => 'credential-one', 'credential_id_hash' => hash('sha256', 'credential-one'),
            'public_key' => $before['public_key'], 'counter' => 29, 'rp_id' => self::RP_ID, 'name' => 'Existing device',
        ]);
        $this->assertDatabaseHas('local_identity_migrations', ['user_id' => $id, 'passkeys_copied' => 1]);
        $this->assertSame($before, (array) DB::table('auth_passkeys')->find($key));
        $this->assertSame('unchanged', $this->import(true, copyPasskeys: true, rpId: self::RP_ID, origin: self::HOST)['accounts'][0]['status']);
    }

    public function test_a_passkey_already_at_the_provider_is_never_copied_twice(): void
    {
        $id = $this->hostUser();
        $this->hostPasskey($id, 'credential-held');
        $holder = app(EmbeddedContext::class)->run(fn () => ProviderUser::factory()->create(['id' => 300, 'email' => 'holder@example.test']));
        DB::table('auth_manager_webauthn_credentials')->insert([
            'user_id' => $holder->id, 'credential_id' => 'credential-held', 'credential_id_hash' => hash('sha256', 'credential-held'),
            'public_key' => base64_encode('key'), 'counter' => 1, 'rp_id' => self::RP_ID,
        ]);

        $report = $this->import(true, copyPasskeys: true, rpId: self::RP_ID, origin: self::HOST);

        $this->assertSame('passkey_already_at_provider', $report['accounts'][0]['reason']);
        $this->assertNull(DB::table('users')->where('id', $id)->value('oauth_subject'));
        $this->assertDatabaseCount('auth_manager_webauthn_credentials', 1);
    }

    public function test_an_ip_origin_cannot_copy_passkeys_using_a_dns_suffix_as_its_rp(): void
    {
        $id = $this->hostUser();
        $key = $this->hostPasskey($id, 'invalid-ip-rp', ['rp_id' => '0.0.1']);
        $before = (array) DB::table('auth_passkeys')->find($key);
        config([
            'app.url' => 'https://127.0.0.1',
            'bherila-auth.passkeys.rp_id' => '0.0.1',
            'auth-manager-embedded.overlay.bherila-auth.passkeys.rp_id' => '0.0.1',
        ]);

        foreach ([false, true] as $apply) {
            $report = $this->import($apply, copyPasskeys: true, rpId: '0.0.1', origin: 'https://127.0.0.1');
            $this->assertTrue($report['failed']);
            $this->assertSame('passkey_origin_or_rp_incompatible', $report['accounts'][0]['reason']);
        }
        $this->assertNothingImported();
        $this->assertDatabaseCount('auth_manager_webauthn_credentials', 0);
        $this->assertNull(DB::table('users')->where('id', $id)->value('oauth_subject'));
        $this->assertSame($before, (array) DB::table('auth_passkeys')->find($key));
    }

    public function test_incompatible_hashes_and_unknown_passkey_rp_fail_closed_unless_omission_is_explicit(): void
    {
        $this->hostUser(['password' => 'not-a-supported-hash']);
        $unknownRp = $this->hostUser();
        $this->hostPasskey($unknownRp, 'legacy-credential', ['rp_id' => null]);

        $report = $this->import(true, copyPasskeys: true, rpId: self::RP_ID, origin: self::HOST);
        $this->assertSame(['password_reset_required', 'passkey_record_incompatible'], array_column($report['accounts'], 'reason'));
        $this->assertNothingImported();

        $report = $this->import(true, [$unknownRp], leavePasskeys: true);
        $this->assertSame('migrated', $report['accounts'][0]['status']);
        $this->assertSame('passkeys_left_local', $report['accounts'][0]['reason']);
        $this->assertSame(0, $report['accounts'][0]['passkeys']);
        $this->assertDatabaseCount('auth_passkeys', 1);
        $this->assertDatabaseCount('auth_manager_webauthn_credentials', 0);
    }

    public function test_a_failure_after_writing_the_binding_rolls_back_everything_and_retry_is_unambiguous(): void
    {
        $id = $this->hostUser();
        Schema::connection('auth-manager')->drop('auth_audit_log');

        $report = $this->import(true);

        $this->assertSame(['conflict', 'database_conflict'], [$report['accounts'][0]['status'], $report['accounts'][0]['reason']]);
        $this->assertTrue($report['failed']);
        $this->assertNull(DB::table('users')->where('id', $id)->value('oauth_provider'));
        $this->assertNull(DB::table('users')->where('id', $id)->value('oauth_subject'));
        $this->assertDatabaseCount('auth_manager_users', 0);
        $this->assertDatabaseCount('auth_manager_oauth_client_grants', 0);
        $this->assertDatabaseCount('local_identity_migrations', 0);
        Schema::connection('auth-manager')->create('auth_audit_log', static function (Blueprint $table): void {
            $table->id();
            $table->unsignedBigInteger('user_id')->nullable();
            $table->string('event');
            $table->string('auth_method')->nullable();
            $table->boolean('succeeded');
            $table->timestamps();
        });
        $this->assertSame('migrated', $this->import(true)['accounts'][0]['status']);
        $this->assertDatabaseHas('auth_manager_auth_audit_log', ['user_id' => $id, 'event' => 'local_identity_imported']);
    }

    public function test_subject_reservation_includes_unselected_deleted_and_purged_source_ids(): void
    {
        $selected = $this->hostUser();
        $this->hostUser(['id' => 500, 'deleted_at' => now()]);
        $this->hostUser(['id' => 900]);
        DB::table('users')->where('id', 900)->delete();

        $report = $this->import(true, [$selected]);

        $this->assertTrue($report['sequence_raised']);
        $this->assertGreaterThanOrEqual(901, $report['next_subject_floor']);
        $this->assertSame([$selected], array_column($report['accounts'], 'user_id'));
        $later = app(EmbeddedContext::class)->run(fn () => ProviderUser::factory()->create());
        $this->assertGreaterThanOrEqual(901, $later->id);
        $this->assertDatabaseMissing('auth_manager_users', ['id' => 500]);
    }

    public function test_unknown_selected_accounts_fail_preflight(): void
    {
        $id = $this->hostUser();

        $this->expectRefusal(fn () => $this->import(true, [$id, 999]), 'do not exist');
    }

    public function test_separate_provider_databases_are_refused_before_any_write(): void
    {
        $this->hostUser();
        DB::connection('auth-manager')->setDatabaseName('a-different-database');

        $this->expectRefusal(fn () => $this->import(true), 'same physical database');
    }

    public function test_a_shared_connection_or_an_open_transaction_is_refused_before_any_write(): void
    {
        $this->hostUser();
        config(['auth-manager-embedded.host_import.connection' => 'auth-manager']);
        $this->expectRefusal(fn () => $this->import(true), 'not the provider');

        config(['auth-manager-embedded.host_import.connection' => null]);
        DB::connection('host')->beginTransaction();
        try {
            $this->expectRefusal(fn () => $this->import(true), 'outside an existing transaction');
        } finally {
            DB::connection('host')->rollBack();
        }
    }

    public function test_weaker_provider_authentication_is_refused_before_any_write(): void
    {
        $this->hostUser();
        config(['auth-manager.sign_in.code_only' => true]);

        $this->expectRefusal(fn () => $this->import(true), 'AUTH_MANAGER_REQUIRE_CODE_AFTER_PASSWORD=true');
    }

    public function test_a_host_not_staged_for_the_embedded_provider_is_refused_before_any_write(): void
    {
        $this->hostUser();
        config(['auth.sign_in' => 'local']);
        $this->expectRefusal(fn () => $this->import(true), 'host configuration [auth.sign_in] must be "embedded"');

        // A host without such a switch can turn the requirement off explicitly.
        config(['auth-manager-embedded.host_import.required_host_config' => []]);
        $this->assertSame('ready', $this->import(false)['accounts'][0]['status']);
    }

    /** @return array<string, array{string, bool}> */
    public static function invalidClients(): array
    {
        $cases = [];
        foreach (['wrong_secret', 'public_client', 'host_provider', 'foreign_provider', 'wrong_callback', 'revoked'] as $case) {
            $cases[$case.' dry run'] = [$case, false];
            $cases[$case.' apply'] = [$case, true];
        }

        return $cases;
    }

    #[DataProvider('invalidClients')]
    public function test_invalid_clients_are_refused_before_any_write(string $case, bool $apply): void
    {
        $this->hostUser();
        $sequence = new TableSequence(DB::connection('auth-manager'));
        $before = $sequence->next('users');
        if ($case === 'wrong_secret') {
            config(['bherila-auth.oauth_client.client_secret' => 'wrong-client-secret']);
        } elseif ($case === 'wrong_callback') {
            config(['bherila-auth.oauth_client.redirect_uri' => self::HOST.'/elsewhere']);
        } else {
            $change = match ($case) {
                'public_client' => ['secret' => null],
                'host_provider' => ['provider' => 'users'],
                'revoked' => ['revoked' => true],
                default => ['provider' => 'a-foreign-provider'],
            };
            DB::table('auth_manager_oauth_clients')->where('id', config('bherila-auth.oauth_client.client_id'))->update($change);
        }

        $message = $this->expectRefusal(fn () => $this->import($apply), 'active and confidential');

        $this->assertStringNotContainsString('wrong-client-secret', $message);
        $this->assertSame($before, $sequence->next('users'));
    }

    public function test_a_host_with_its_own_table_and_column_names_is_imported_through_configuration(): void
    {
        Schema::create('members', static function (Blueprint $table): void {
            $table->id('member_id');
            $table->string('display_name');
            $table->string('mail');
            $table->string('pass_hash');
            $table->timestamp('verified_on')->nullable();
            $table->timestamp('banned_at')->nullable();
            $table->string('idp_name')->nullable();
            $table->string('idp_subject')->nullable();
        });
        $this->createLedger('member_identity_ledger', 'members', 'member_id');
        $hash = password_hash(self::PASSWORD, PASSWORD_BCRYPT, ['cost' => 4]);
        DB::table('members')->insert([
            ['member_id' => 7, 'display_name' => 'Synthetic Member', 'mail' => 'member@example.test', 'pass_hash' => $hash, 'verified_on' => '2026-02-03 04:05:06', 'banned_at' => null],
            ['member_id' => 8, 'display_name' => 'Synthetic Banned', 'mail' => 'banned@example.test', 'pass_hash' => $hash, 'verified_on' => null, 'banned_at' => '2026-05-06 07:08:09'],
        ]);
        config(['auth-manager-embedded.host_import' => [
            'connection' => null,
            'model' => null,
            'table' => 'members',
            'columns' => [
                'id' => 'member_id', 'name' => 'display_name', 'email' => 'mail', 'password' => 'pass_hash',
                'email_verified_at' => 'verified_on', 'disabled' => 'banned_at', 'deleted_at' => null,
                'password_change_required' => null, 'provider' => 'idp_name', 'subject' => 'idp_subject',
            ],
            'ledger_table' => 'member_identity_ledger',
            'passkeys' => ['table' => false],
            'required_host_config' => [],
        ]]);

        $report = $this->import(true);

        $this->assertFalse($report['failed']);
        $this->assertSame(9, $report['next_subject_floor']);
        $this->assertSame([7, 8], array_column($report['accounts'], 'user_id'));
        $this->assertSame(['migrated', 'migrated_disabled'], array_column($report['accounts'], 'status'));
        $this->assertSame([[], ['disabled']], array_column($report['accounts'], 'disabled_reasons'));
        $this->assertDatabaseHas('auth_manager_users', [
            'id' => 7, 'subject' => '7', 'name' => 'Synthetic Member', 'email' => 'member@example.test',
            'password' => $hash, 'email_verified_at' => '2026-02-03 04:05:06', 'disabled_at' => null, 'deleted_at' => null,
        ]);
        $this->assertNotNull(DB::table('auth_manager_users')->where('id', 8)->value('disabled_at'));
        $this->assertDatabaseHas('members', ['member_id' => 7, 'idp_name' => self::PROVIDER, 'idp_subject' => '7']);
        $this->assertDatabaseHas('members', ['member_id' => 8, 'idp_name' => self::PROVIDER, 'idp_subject' => '8', 'banned_at' => '2026-05-06 07:08:09']);
        $this->assertSame([7], DB::table('auth_manager_oauth_client_grants')->pluck('subject')->map(fn ($subject): int => (int) $subject)->all());
        $this->assertSame(2, DB::table('member_identity_ledger')->count());
        $this->assertSame(0, DB::table('local_identity_migrations')->count());
        $this->assertSame(['unchanged', 'unchanged'], array_column($this->import(true)['accounts'], 'status'));
    }

    public function test_the_host_table_and_connection_can_come_from_its_account_model(): void
    {
        $id = $this->hostUser();
        config([
            'auth-manager-embedded.host_import.table' => null,
            'auth-manager-embedded.host_import.model' => HostImportAccount::class,
        ]);

        $this->assertSame('migrated', $this->import(true)['accounts'][0]['status']);
        $this->assertDatabaseHas('users', ['id' => $id, 'oauth_subject' => (string) $id]);
    }

    public function test_passkey_columns_are_mapped_from_the_host_names(): void
    {
        Schema::create('member_keys', static function (Blueprint $table): void {
            $table->id('key_id');
            $table->unsignedBigInteger('owner_id');
            $table->string('cred');
            $table->string('cred_hash')->nullable();
            $table->text('cose_key');
            $table->unsignedBigInteger('sign_count');
            $table->string('relying_party')->nullable();
            $table->json('hints')->nullable();
            $table->string('name')->default('Passkey');
        });
        $id = $this->hostUser();
        DB::table('member_keys')->insert([
            'key_id' => 90, 'owner_id' => $id, 'cred' => 'mapped-credential', 'cred_hash' => hash('sha256', 'mapped-credential'),
            'cose_key' => base64_encode('opaque-cose-public-key'), 'sign_count' => 12, 'relying_party' => self::RP_ID,
            'hints' => '["usb"]', 'name' => 'Mapped device',
        ]);
        config(['auth-manager-embedded.host_import.passkeys' => [
            'table' => 'member_keys',
            'columns' => [
                'id' => 'key_id', 'user_id' => 'owner_id', 'credential_id' => 'cred', 'credential_id_hash' => 'cred_hash',
                'public_key' => 'cose_key', 'counter' => 'sign_count', 'rp_id' => 'relying_party', 'transports' => 'hints',
            ],
        ]]);

        $report = $this->import(true, copyPasskeys: true, rpId: self::RP_ID, origin: self::HOST);

        $this->assertSame(['migrated', 1], [$report['accounts'][0]['status'], $report['accounts'][0]['passkeys']]);
        $this->assertDatabaseHas('auth_manager_webauthn_credentials', [
            'user_id' => $id, 'credential_id' => 'mapped-credential', 'credential_id_hash' => hash('sha256', 'mapped-credential'),
            'public_key' => base64_encode('opaque-cose-public-key'), 'counter' => 12, 'rp_id' => self::RP_ID,
            'transports' => '["usb"]', 'name' => 'Mapped device',
        ]);
        $this->assertDatabaseMissing('auth_manager_webauthn_credentials', ['id' => 90]);
    }

    /** @return array<string, array{array<string, mixed>, string}> */
    public static function invalidSettings(): array
    {
        return [
            'unstated optional column' => [['columns.disabled' => '__unset'], 'columns.disabled must be set'],
            'missing required column' => [['columns.email' => null], 'columns.email must be a plain table or column name'],
            'unsafe column name' => [['columns.email' => 'email) or (1'], 'columns.email must be a plain table or column name'],
            'reused column' => [['columns.subject' => 'oauth_provider'], 'different host column for each purpose'],
            'absent column' => [['columns.name' => 'nickname'], 'has no column [nickname]'],
            'absent table' => [['table' => 'no_such_accounts'], 'table [no_such_accounts] does not exist'],
            'absent ledger' => [['ledger_table' => 'no_such_ledger'], 'ownership ledger [no_such_ledger]'],
            'absent passkey table' => [['passkeys.table' => 'no_such_passkeys'], 'passkey table [no_such_passkeys] does not exist'],
            'absent passkey column' => [['passkeys.columns.counter' => 'uses'], 'has no column [uses]'],
            'unstated passkey column' => [['passkeys.columns.rp_id' => '__unset'], 'passkeys.columns.rp_id must be a plain'],
            'provider model' => [['table' => null, 'model' => ProviderUser::class], 'not the provider'],
            'not a model' => [['table' => null, 'model' => RuntimeException::class], 'Eloquent account model'],
            'unknown connection' => [['connection' => 'no-such-connection'], 'host connection [no-such-connection] does not exist'],
            'listed host requirement' => [['required_host_config' => ['auth.sign_in']], 'required_host_config must map'],
        ];
    }

    /** @param array<string, mixed> $changes */
    #[DataProvider('invalidSettings')]
    public function test_incomplete_or_unsafe_settings_are_refused_clearly_before_any_write(array $changes, string $message): void
    {
        $this->hostUser();
        $settings = (array) config('auth-manager-embedded.host_import');
        foreach ($changes as $key => $value) {
            if ($value === '__unset') {
                data_forget($settings, $key);
            } else {
                data_set($settings, $key, $value);
            }
        }
        config(['auth-manager-embedded.host_import' => $settings]);

        $this->expectRefusal(fn () => $this->import(true), $message);
    }

    public function test_a_host_without_a_resolvable_passkey_table_must_say_so(): void
    {
        $id = $this->hostUser();
        config(['bherila-auth.passkeys.table' => null]);
        $this->expectRefusal(fn () => $this->import(true), 'passkeys.table');

        config(['auth-manager-embedded.host_import.passkeys.table' => false]);
        $this->assertSame('migrated', $this->import(true)['accounts'][0]['status']);
        $this->assertDatabaseHas('users', ['id' => $id, 'oauth_subject' => (string) $id]);
    }

    public function test_the_command_validates_its_options(): void
    {
        $this->hostUser();

        $this->artisan('auth-manager:import-host-identities', ['--user' => ['01']])
            ->expectsOutputToContain('--user must contain positive integer account IDs.')
            ->assertExitCode(2);
        $this->artisan('auth-manager:import-host-identities', ['--copy-passkeys' => true, '--leave-passkeys' => true])
            ->expectsOutputToContain('Choose either --copy-passkeys or --leave-passkeys, never both.')
            ->assertFailed();
        $this->artisan('auth-manager:import-host-identities', ['--user' => ['999']])
            ->expectsOutputToContain('do not exist')
            ->assertFailed();
        $this->assertNothingImported();
    }

    /**
     * @param  list<int>  $ids
     * @return array{apply: bool, next_subject_floor: int, sequence_raised: bool, failed: bool, accounts: list<array{user_id: int, status: string, reason: string, passkeys: int, disabled_reasons: list<string>}>}
     */
    private function import(bool $apply, array $ids = [], bool $copyPasskeys = false, bool $leavePasskeys = false, ?string $rpId = null, ?string $origin = null): array
    {
        return app(HostIdentityImport::class)->run($apply, $ids, $copyPasskeys, $leavePasskeys, $rpId, $origin);
    }

    /** @param callable(): mixed $import */
    private function expectRefusal(callable $import, string $message): string
    {
        $before = DB::table('users')->orderBy('id')->get()->map(fn (object $row): array => (array) $row)->all();
        $refusal = null;
        try {
            $import();
        } catch (RuntimeException $exception) {
            $refusal = $exception->getMessage();
        }
        $this->assertIsString($refusal, 'The import must be refused: '.$message);
        $this->assertStringContainsString($message, $refusal);
        $this->assertNothingImported();
        $this->assertSame($before, DB::table('users')->orderBy('id')->get()->map(fn (object $row): array => (array) $row)->all());

        return $refusal;
    }

    private function assertNothingImported(): void
    {
        $this->assertDatabaseCount('auth_manager_users', 0);
        $this->assertDatabaseCount('auth_manager_oauth_client_grants', 0);
        $this->assertDatabaseCount('auth_manager_webauthn_credentials', 0);
        $this->assertSame(0, DB::table('auth_manager_auth_audit_log')->where('event', 'local_identity_imported')->count());
        $this->assertDatabaseCount('local_identity_migrations', 0);
    }

    /** @param array<string, mixed> $attributes */
    private function hostUser(array $attributes = []): int
    {
        $this->people++;

        return (int) DB::table('users')->insertGetId([
            'name' => 'Synthetic Person '.$this->people,
            'email' => 'person-'.$this->people.'@example.test',
            'email_verified_at' => '2026-01-02 03:04:05',
            'password' => password_hash(self::PASSWORD, PASSWORD_BCRYPT, ['cost' => 4]),
            'created_at' => '2026-01-01 00:00:00',
            'updated_at' => '2026-01-01 00:00:00',
            ...$attributes,
        ]);
    }

    /** @param array<string, mixed> $attributes */
    private function hostPasskey(int $userId, string $credentialId, array $attributes = []): int
    {
        return (int) DB::table('auth_passkeys')->insertGetId([
            'user_id' => $userId,
            'credential_id' => $credentialId,
            'credential_id_hash' => hash('sha256', $credentialId),
            'public_key' => base64_encode('opaque-cose-public-key'),
            'counter' => 3,
            'rp_id' => self::RP_ID,
            'transports' => '["internal"]',
            ...$attributes,
        ]);
    }

    private function createLedger(string $name, string $accounts = 'users', string $key = 'id'): void
    {
        Schema::create($name, static function (Blueprint $table) use ($accounts, $key): void {
            $table->id();
            $table->foreignId('user_id')->unique()->constrained($accounts, $key)->cascadeOnDelete();
            $table->string('provider', 64);
            $table->string('subject', 255);
            $table->string('client_id', 255);
            $table->string('target_fingerprint', 64);
            $table->string('source_fingerprint', 64);
            $table->unsignedInteger('passkeys_copied');
            $table->timestamps();
        });
    }
}

class HostImportAccount extends Model
{
    protected $table = 'users';
}
