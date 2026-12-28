<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use BWH\AuthManager\Services\DirectoryCopy\FederationArchive;
use BWH\AuthManager\Services\DirectoryCopy\PrivateArchiveFile;
use BWH\AuthManager\Services\Federation\FederationAudit;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use BWH\AuthManager\Services\OffboxAuditExport;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Tests\TestCase;

class FederationDirectoryTest extends TestCase
{
    use RefreshDatabase;

    private string $directory;

    private const ISSUER = 'https://upstream.example.test';

    private const SUBJECT = 'SubjectABC';

    protected function setUp(): void
    {
        parent::setUp();
        $this->directory = sys_get_temp_dir().'/synthetic-federation-'.Str::uuid();
        File::makeDirectory($this->directory, 0700);
        config([
            'app.url' => 'https://id.example.test',
            'bherila-auth.passkeys.rp_id' => 'example.test',
            'auth-manager.federation.enabled' => true,
            'auth-manager.federation.allowed_issuers' => [self::ISSUER],
            'auth-manager.federation.client_secrets' => ['family' => 'synthetic-secret-value'],
            'auth-manager.recovery.epoch' => 1,
            'auth-manager.recovery.high_water_guard' => true,
            'auth-manager.recovery.high_water_path' => $this->directory.'/high-water.json',
            'auth-manager.recovery.audit_export.disk' => 'federation-export',
            'auth-manager.recovery.audit_export.prefix' => 'audit',
            'auth-manager.recovery.audit_export.state_path' => $this->directory.'/state.json',
        ]);
    }

    protected function tearDown(): void
    {
        DB::setDefaultConnection('sqlite');
        DB::purge('federation-target');
        File::deleteDirectory($this->directory);
        parent::tearDown();
    }

    public function test_c9_directory_command_moves_history_and_retired_pairs_without_deployment_secrets_or_renewals(): void
    {
        [$admin, $user, $provider, $rule, $link] = $this->directory();
        LinkedIdentity::query()->forceCreate([
            'former_user_id' => $user->id, 'issuer' => self::ISSUER, 'upstream_subject' => 'SubjectAbc',
            'linked_by' => 'admin', 'linked_at' => now(), 'verification_source' => 'administrator',
            'retired_at' => now(), 'retired_reason' => 'provider_deleted',
        ]);
        $provider->forceFill(['client_secret' => 'synthetic-secret-value'])->save();
        DB::table('sign_in_rule_domains')->insert(['sign_in_rule_id' => $rule->id, 'domain' => 'person@mail.example.test', 'alias' => true]);
        $file = $this->directory.'/private.json';
        $this->artisan('identity:directory-export', ['--output' => $file])->assertSuccessful();
        $bytes = PrivateArchiveFile::read($file);
        $this->assertSame(DirectoryArchive::VERSION, json_decode($bytes, true)['version']);
        $archive = DirectoryArchive::decode($bytes);
        $row = DirectoryArchive::unpackRow($archive['payload']['tables']['identity_providers'][0]);
        $this->assertSame('family', $row['client_secret_reference']);
        $this->assertArrayNotHasKey('client_secret', $row);
        $this->assertNotContains('synthetic-secret-value', $row);
        $this->freshTarget();
        app(DirectoryTransfer::class)->import($archive['checksum'], $archive['payload'], true);
        $this->assertDatabaseHas('emergency_access_designations', ['user_id' => $admin->id]);
        $this->assertDatabaseHas('identity_providers', ['id' => $provider->id, 'tested_at' => null]);
        $this->assertSame(['family.example.test', 'person@mail.example.test'], SignInRule::query()->findOrFail($rule->id)->appliesTo());
        $this->assertDatabaseHas('linked_identities', ['id' => $link->id, 'user_id' => $user->id, 'window_renewed_at' => null, 'outage_verified_at' => null]);
        $this->assertNotNull($link->fresh()->last_authenticated_at);
        $links = app(LinkedIdentities::class);
        $this->assertTrue($links->claimed(self::ISSUER, 'SubjectAbc'));
        $this->assertNull($links->resolve(self::ISSUER, 'SubjectAbc'));
        $restored = $links->resolve(self::ISSUER, self::SUBJECT);
        $this->assertSame($user->id, $restored?->id);
        $this->assertFalse(app(FederationPolicy::class)->current($restored));
    }

    public function test_c9_import_refuses_duplicate_pairs_missing_accounts_and_a_required_rule_without_emergency_access(): void
    {
        $this->directory();
        $data = app(DirectoryTransfer::class)->snapshot();
        $this->freshTarget();
        $duplicate = $data;
        $row = $data['tables']['linked_identities'][0];
        $row['id'] = base64_encode((string) $duplicate['sequence_floors']['linked_identities']++);
        $duplicate['tables']['linked_identities'][] = $row;
        $this->refused($duplicate, 'repeated upstream identity');
        $missing = $data;
        $missing['tables']['linked_identities'][0]['user_id'] = base64_encode('99999');
        $this->refused($missing, 'missing referenced identity');
        $missing['tables']['linked_identities'][0]['user_id'] = null;
        $this->refused($missing, 'missing account');
        $invalid = $data;
        $invalid['tables']['emergency_access_designations'][0]['user_id'] = $row['user_id'];
        $this->refused($invalid, 'invalid emergency-access designation');
        $invalid = $data;
        $invalid['tables']['users'][0]['user_role'] = base64_encode('user');
        $this->refused($invalid, 'requires a local administrator');
        $invalid = $data;
        $invalid['tables']['sign_in_rule_domains'][0]['domain'] = base64_encode('Person@mail.example.test');
        $this->refused($invalid, 'invalid or repeated sign-in domain or address');
        $data['tables']['emergency_access_designations'] = [];
        $this->refused($data, 'local emergency access');
        $this->assertDatabaseCount('users', 0);
    }

    public function test_c9_a_version_seven_archive_still_imports_with_empty_federation_tables(): void
    {
        $person = User::factory()->create();
        $snapshot = app(DirectoryTransfer::class)->snapshot();
        foreach ([...array_keys(FederationArchive::COLUMNS), 'identity_merges', 'identity_merge_clients'] as $table) {
            unset($snapshot['tables'][$table], $snapshot['sequence_floors'][$table]);
        }
        $envelope = json_decode(DirectoryArchive::encode($snapshot), true);
        $envelope['version'] = 7;
        $archive = DirectoryArchive::decode(json_encode($envelope, JSON_THROW_ON_ERROR));
        $this->freshTarget();
        app(DirectoryTransfer::class)->import($archive['checksum'], $archive['payload'], true);
        $this->assertDatabaseHas('users', ['id' => $person->id]);
        $this->assertDatabaseCount('linked_identities', 0);
    }

    public function test_an_archive_carries_automatic_links_and_opt_ins_and_an_older_one_has_neither(): void
    {
        [, , , $rule, $link] = $this->directory();
        $rule->forceFill(['automatic_linking' => true])->save();
        $link->forceFill(['linked_by' => LinkedIdentity::LINKED_BY_AUTO])->save();
        $snapshot = app(DirectoryTransfer::class)->snapshot();
        $older = $snapshot;
        unset($older['tables']['sign_in_rules'][0]['automatic_linking']);
        $envelope = json_decode(DirectoryArchive::encode($older), true);
        $envelope['version'] = 11;
        $older = DirectoryArchive::decode(json_encode($envelope, JSON_THROW_ON_ERROR));

        foreach (['linked_identities' => 'linked_by', 'sign_in_rules' => 'automatic_linking'] as $table => $column) {
            $invalid = $snapshot;
            $invalid['tables'][$table][0][$column] = base64_encode('else');
            $this->refused($invalid, $table === 'sign_in_rules' ? 'invalid sign-in rule' : 'invalid or repeated upstream identity');
        }
        $this->freshTarget();
        app(DirectoryTransfer::class)->import($older['checksum'], $older['payload'], true);
        $this->assertFalse(SignInRule::query()->sole()->automatic_linking);
        DB::purge('federation-target');
        $this->freshTarget();
        $archive = DirectoryArchive::decode(DirectoryArchive::encode($snapshot));
        app(DirectoryTransfer::class)->import($archive['checksum'], $archive['payload'], true);
        $this->assertTrue(SignInRule::query()->sole()->automatic_linking);
        $this->assertSame('auto', LinkedIdentity::query()->sole()->linked_by);
    }

    public function test_c10_c11_g36_offbox_events_reconcile_a_restore_before_an_unlink_and_never_renew_a_window(): void
    {
        Storage::fake('federation-export');
        [$admin, $user, $provider, $rule, $link] = $this->directory();
        $user->forceFill(['email' => 'first@optional.example.test'])->save();
        $other = User::factory()->create(['email' => 'second@family.example.test']);
        $remaining = $this->link($other, $provider, 'OtherSubject');
        $this->assertTrue(app(FederationPolicy::class)->current($other));
        $audit = app(FederationAudit::class);
        $audit->provider(Request::create('/'), $admin, FederationAudit::EVENT_PROVIDER_UPDATED, $provider, ['enabled']);
        $audit->rule(Request::create('/'), $admin, FederationAudit::EVENT_RULE_UPDATED, $rule, $provider, ['mode'], ['family.example.test']);
        $audit->link(Request::create('/'), $admin, $user, FederationAudit::EVENT_IDENTITY_LINKED, $link);
        $this->actingAs($admin)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $admin->credential_version,
            RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $admin->id, 'authenticated_at' => now()->timestamp],
        ])->deleteJson("/api/admin/users/{$user->id}/linked-identities/{$link->id}")->assertOk();
        Auth::logout();

        $this->travel(2)->minutes();
        $export = app(OffboxAuditExport::class)->export(1);
        $jsonl = gzdecode(Storage::disk('federation-export')->get($export['objects'][0]));
        $this->assertStringNotContainsString(self::SUBJECT, $jsonl);
        $this->assertStringNotContainsString($user->email, $jsonl);
        $rows = collect(explode("\n", trim($jsonl)))->map(static fn (string $row): array => json_decode($row, true))->keyBy('event');
        foreach (['identity_provider_updated', 'sign_in_rule_updated', 'linked_identity_bound', 'linked_identity_unlinked'] as $event) {
            $this->assertTrue($rows->has($event));
        }
        $unlink = $rows->get('linked_identity_unlinked');
        $this->assertSame(hash('sha256', self::SUBJECT), $unlink['metadata']['upstream_subject_sha256']);
        $file = $this->directory.'/unlinks.jsonl';
        PrivateArchiveFile::write($file, json_encode($unlink, JSON_THROW_ON_ERROR)."\n");

        // Restore the exact link, generation and audit tail from before the unlink.
        AuthAuditLog::query()->where('id', '>=', $unlink['id'])->delete();
        DB::table('linked_identities')->where('id', $link->id)->update($link->getRawOriginal() + ['retired_at' => null, 'retired_reason' => null, 'former_user_id' => null]);
        DB::table('users')->where('id', $user->id)->update(['credential_version' => 0]);
        $this->post('/login/federation/start')->assertStatus(503)->assertHeader('Retry-After', '60');
        $this->get('/login/federation/family/callback')->assertStatus(503);
        $this->assertFalse(app(FederationPolicy::class)->current($other));
        $arguments = ['file' => $file, '--previous-epoch' => '1'];
        $this->artisan('auth-manager:federation-recover', $arguments + ['--apply' => true])->assertFailed();

        config(['auth-manager.recovery.epoch' => 2]);
        $this->artisan('auth-manager:federation-recover', $arguments)->expectsOutputToContain('Would retire 1')->assertSuccessful();
        $this->assertNull($link->fresh()->retired_at);
        $this->assertSame($other->id, app(LinkedIdentities::class)->resolve(self::ISSUER, 'OtherSubject')?->id);
        $invalid = $unlink;
        $invalid['metadata']['upstream_subject_sha256'] = hash('sha256', 'WrongSubject');
        PrivateArchiveFile::write($file.'.bad', json_encode($invalid, JSON_THROW_ON_ERROR));
        $this->artisan('auth-manager:federation-recover', ['file' => $file.'.bad', '--apply' => true, '--previous-epoch' => '1'])->assertFailed();
        $this->assertNotNull($remaining->fresh()->window_renewed_at);
        $this->artisan('auth-manager:federation-recover', $arguments + ['--apply' => true])->expectsOutputToContain('Retired 1')->assertSuccessful();
        $this->artisan('auth-manager:federation-recover', $arguments + ['--apply' => true])->expectsOutputToContain('Retired 0')->assertSuccessful();
        $this->assertSame(1, (int) $user->fresh()->credential_version);
        $this->assertNull(app(LinkedIdentities::class)->resolve(self::ISSUER, self::SUBJECT));
        $this->assertSame($user->id, $link->fresh()->former_user_id);
        $this->assertNotNull($remaining->fresh()->last_authenticated_at);
        $this->assertNull($remaining->fresh()->window_renewed_at);
        $this->assertNull($remaining->fresh()->outage_verified_at);
        $this->assertFalse(app(FederationPolicy::class)->current($other));
    }

    /** @return array{User, User, IdentityProvider, SignInRule, LinkedIdentity} */
    private function directory(): array
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create(['email' => 'first@family.example.test']);
        $provider = IdentityProvider::query()->forceCreate([
            'key' => 'family', 'display_name' => 'Family', 'issuer' => self::ISSUER, 'type' => 'auth_manager',
            'client_id' => 'synthetic', 'client_secret_reference' => 'family', 'tested_at' => now(), 'enabled' => true,
        ]);
        $rule = SignInRule::query()->forceCreate(['identity_provider_id' => $provider->id, 'mode' => 'required', 'enabled' => true]);
        DB::table('sign_in_rule_domains')->insert(['sign_in_rule_id' => $rule->id, 'domain' => 'family.example.test']);
        DB::table('emergency_access_designations')->insert(['user_id' => $admin->id, 'designated_at' => now()]);

        return [$admin, $person, $provider, $rule, $this->link($person, $provider, self::SUBJECT)];
    }

    private function link(User $user, IdentityProvider $provider, string $subject): LinkedIdentity
    {
        return LinkedIdentity::query()->forceCreate([
            'user_id' => $user->id, 'identity_provider_id' => $provider->id, 'issuer' => self::ISSUER,
            'upstream_subject' => $subject, 'linked_by' => 'admin', 'linked_at' => now(), 'verification_source' => 'administrator',
            'last_authenticated_at' => now(), 'window_renewed_at' => now(), 'outage_verified_at' => now(),
        ]);
    }

    private function freshTarget(): void
    {
        config(['database.connections.federation-target' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '', 'foreign_key_constraints' => true]]);
        DB::setDefaultConnection('federation-target');
        config(['passport.connection' => 'federation-target']);
        $this->artisan('migrate', ['--database' => 'federation-target', '--force' => true])->assertSuccessful()->run();
    }

    /** @param array<string,mixed> $data */
    private function refused(array $data, string $reason): void
    {
        try {
            app(DirectoryTransfer::class)->import(str_repeat('a', 64), $data, false);
            $this->fail('An invalid directory was accepted.');
        } catch (InvalidArgumentException $error) {
            $this->assertStringContainsString($reason, $error->getMessage());
        }
    }
}
