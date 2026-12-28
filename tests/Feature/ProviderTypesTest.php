<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\OAuth\OAuthIdentity;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use BWH\AuthManager\Services\Federation\ProviderTypes\AuthManagerType;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderField;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderRefusal;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderType;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderTypes;
use BWH\AuthManager\Services\Federation\SignInRules;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/** Provider types as adapters (docs/federation.md, "Provider types"), through a synthetic second type. */
class ProviderTypesTest extends TestCase
{
    use RefreshDatabase;

    private const ISSUER = 'https://upstream-id.example.test';

    private const DOMAIN = 'family.example.test';

    private const SETTINGS = ['tenant' => 'synthetic-tenant', 'hint' => 'synthetic-hint'];

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        config([
            'auth-manager.federation.enabled' => true,
            'auth-manager.federation.allowed_issuers' => [self::ISSUER],
            'auth-manager.federation.client_secrets' => ['upstream' => 'synthetic-secret-value'],
        ]);
    }

    public function test_auth_manager_has_no_settings_of_its_own_and_an_unknown_type_is_refused(): void
    {
        $types = new ProviderTypes;
        $this->assertSame(['auth_manager', 'google', 'entra'], $types->keys());
        $this->assertSame(['key' => 'auth_manager', 'label' => 'Auth Manager', 'issuer_template' => null, 'callback_issuer_policy' => null, 'automatic_linking' => false, 'fields' => []], $types->payload()[0]);
        $this->assertTrue($types->accepts('auth_manager', null, self::ISSUER, 'required'));
        $this->assertFalse($types->accepts('auth_manager', self::SETTINGS, self::ISSUER, 'required'));
        $this->assertFalse($types->accepts('unknown', null, self::ISSUER, 'required'));

        $admin = $this->admin();
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->input(['type' => 'unknown']))
            ->assertUnprocessable()->assertJsonValidationErrors('type');
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->input(['type' => 'auth_manager', 'type_settings' => self::SETTINGS]))
            ->assertUnprocessable()->assertJsonValidationErrors('type_settings');
        foreach (['issuer', 'callback_issuer_policy'] as $entered) {
            $this->recent($admin)->postJson('/api/admin/federation/providers', array_diff_key($this->input(['type' => 'auth_manager']), [$entered => true]))
                ->assertUnprocessable()->assertJsonValidationErrors($entered);
        }
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->input(['type' => 'auth_manager']))->assertCreated();
        $this->assertNull(IdentityProvider::query()->sole()->type_settings);
    }

    public function test_a_type_validates_its_own_settings_and_the_type_is_permanent(): void
    {
        $this->useSyntheticType();
        $admin = $this->admin();
        foreach ([
            'type_settings.tenant' => ['hint' => 'synthetic-hint'],
            'type_settings' => self::SETTINGS + ['undeclared' => 'x'],
        ] as $error => $settings) {
            $this->recent($admin)->postJson('/api/admin/federation/providers', $this->input(['type_settings' => $settings]))
                ->assertUnprocessable()->assertJsonValidationErrors($error);
        }
        foreach (['*', str_repeat('a', 41), ['nested']] as $tenant) {
            $this->recent($admin)->postJson('/api/admin/federation/providers', $this->input(['type_settings' => ['tenant' => $tenant]]))
                ->assertUnprocessable()->assertJsonValidationErrors('type_settings.tenant');
        }
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->input())
            ->assertCreated()->assertJsonPath('provider.type_settings', self::SETTINGS);
        $this->recent($admin)->patchJson('/api/admin/federation/providers/upstream', ['type' => 'auth_manager'])
            ->assertUnprocessable()->assertJsonValidationErrors('type');
        $this->recent($admin)->patchJson('/api/admin/federation/providers/upstream', ['type_settings' => []])
            ->assertUnprocessable()->assertJsonValidationErrors('type_settings.tenant');
    }

    public function test_a_changed_setting_needs_a_new_test_sign_in_and_the_same_values_change_nothing(): void
    {
        $this->useSyntheticType();
        $admin = $this->admin();
        $provider = $this->provider(['tested_at' => now()]);
        $this->recent($admin)->patchJson('/api/admin/federation/providers/upstream', ['type_settings' => array_reverse(self::SETTINGS, true)])->assertOk();
        $this->assertSame(1, $provider->fresh()?->revision);
        $this->assertSame(0, AuthAuditLog::query()->where('event', 'identity_provider_updated')->count());

        $this->recent($admin)->patchJson('/api/admin/federation/providers/upstream', ['type_settings' => ['tenant' => 'other-tenant']])
            ->assertOk()->assertJsonPath('provider.type_settings', ['tenant' => 'other-tenant'])->assertJsonPath('provider.tested_at', null);
        $this->assertSame(2, $provider->fresh()?->revision);
        $row = AuthAuditLog::query()->where('event', 'identity_provider_updated')->sole();
        $this->assertSame(['type_settings'], $row->metadata['changed_fields']);
        $this->assertStringNotContainsString('other-tenant', (string) json_encode($row->metadata));
    }

    /** @param array<string, mixed> $stored */
    #[DataProvider('unusable')]
    public function test_a_provider_whose_type_or_settings_are_unusable_starts_no_sign_in(array $stored): void
    {
        Http::fake();
        $this->useSyntheticType();
        $provider = $this->provider($stored);
        $this->rule($provider);
        $this->assertFalse(app(FederatedSignIn::class)->usable($provider));
        $this->post('/login/continue', ['email' => 'person@'.self::DOMAIN])->assertRedirect('/login');
        $this->post('/login/federation/start')->assertRedirect('/login')->assertSessionHasErrors('email');
        Http::assertNothingSent();
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function unusable(): array
    {
        return [
            'unknown type' => [['type' => 'unknown', 'type_settings' => null]],
            'missing required setting' => [['type_settings' => null]],
            'setting the type no longer accepts' => [['type_settings' => ['tenant' => '*']]],
        ];
    }

    public function test_the_flow_asks_the_type_for_its_client_settings_hints_subject_and_refusal(): void
    {
        $this->useSyntheticType();
        $provider = $this->provider();
        $this->rule($provider);
        $user = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $link = LinkedIdentity::query()->forceCreate([
            'user_id' => $user->id, 'identity_provider_id' => $provider->id, 'issuer' => self::ISSUER, 'upstream_subject' => 'tenant|person',
            'linked_by' => 'admin', 'linked_at' => now(), 'verification_source' => 'administrator',
        ]);

        $query = $this->start();
        $this->assertSame('synthetic:read', $query['scope']);
        $this->assertSame('synthetic-tenant', $query['tenant_hint']);
        $this->assertSame('synthetic-client', $query['client_id'], 'A type adds parameters and replaces none.');
        $this->assertArrayNotHasKey('auth_manager_federation', $query);

        $this->upstream('refused');
        $this->upstreamCallback($query['state'])->assertRedirect('/login')->assertSessionHasErrors('federation');
        $this->assertGuest();
        $this->assertStringContainsString('Synthetic refusal', (string) AuthAuditLog::query()->get()->toJson());

        $this->upstream('person');
        $this->upstreamCallback($this->start()['state'])->assertRedirect();
        $this->assertAuthenticatedAs($user);
        $this->assertNotNull($link->fresh()?->last_authenticated_at);
    }

    public function test_whether_the_upstream_proved_the_address_is_the_types_answer(): void
    {
        $this->useSyntheticType();
        $this->rule($this->provider());
        $query = $this->start();
        $this->upstream('stranger');
        $this->upstreamCallback($query['state'])->assertRedirect('/login');
        // The upstream says email_verified, but this type does not count it.
        $pending = session(FederatedSignIn::PENDING_LINK_KEY);
        $this->assertSame('tenant|stranger', $pending['subject']);
        $this->assertFalse($pending['email_verified']);
    }

    public function test_every_type_keeps_the_common_subject_bound(): void
    {
        $this->useSyntheticType();
        $this->assertTrue(LinkedIdentities::validSubject('synthetic', 'tenant|person'));
        $this->assertFalse(LinkedIdentities::validSubject('synthetic', str_repeat('a', LinkedIdentity::MAX_SUBJECT_BYTES + 1)));
        $this->assertFalse(LinkedIdentities::validSubject('synthetic', "line\nbreak"));
        $this->assertFalse(LinkedIdentities::validSubject('auth_manager', 'tenant|person'));
    }

    public function test_the_migration_maps_optional_rules_and_a_later_one_still_reads_as_preferred(): void
    {
        $rule = $this->rule($this->provider(['type' => 'auth_manager', 'type_settings' => null]));
        $migration = require database_path('migrations/2026_12_23_000000_add_identity_provider_type_settings.php');
        $migration->down();
        $this->assertFalse(Schema::hasColumn('identity_providers', 'type_settings'));
        DB::table('sign_in_rules')->update(['mode' => 'optional']);
        $migration->up();
        $this->assertSame('preferred', DB::table('sign_in_rules')->value('mode'));
        $this->assertSame(1, (int) DB::table('sign_in_rules')->value('revision'));

        // The previous release can still store it until every process runs this one.
        DB::table('sign_in_rules')->update(['mode' => 'optional']);
        $this->assertSame('preferred', $rule->fresh()?->mode);
        $this->assertSame('preferred', app(SignInRules::class)->forEmail('person@'.self::DOMAIN)?->mode);
        $packed = app(DirectoryTransfer::class)->snapshot()['tables']['sign_in_rules'][0];
        $this->assertSame('preferred', DirectoryArchive::unpackRow($packed)['mode']);
        $this->recent($this->admin())->patchJson('/api/admin/federation/rules/'.$rule->id, ['mode' => 'optional'])
            ->assertUnprocessable()->assertJsonValidationErrors('mode');
    }

    public function test_a_version_eight_archive_imports_without_type_settings_and_with_optional_rules_as_preferred(): void
    {
        $this->rule($this->provider(['type' => 'auth_manager', 'type_settings' => null]));
        $snapshot = app(DirectoryTransfer::class)->snapshot();
        unset($snapshot['tables']['identity_providers'][0]['type_settings']);
        $snapshot['tables']['sign_in_rules'][0]['mode'] = base64_encode('optional');
        $envelope = json_decode(DirectoryArchive::encode($snapshot), true);
        $envelope['version'] = 8;
        $archive = DirectoryArchive::decode(json_encode($envelope, JSON_THROW_ON_ERROR));

        $this->freshTarget();
        app(DirectoryTransfer::class)->import($archive['checksum'], $archive['payload'], true);
        $this->assertSame('preferred', DB::table('sign_in_rules')->value('mode'));
        $this->assertNull(IdentityProvider::query()->sole()->type_settings);
    }

    public function test_an_archive_carries_type_settings_and_refuses_ones_the_type_does_not_accept(): void
    {
        $this->useSyntheticType();
        $this->rule($this->provider());
        $snapshot = app(DirectoryTransfer::class)->snapshot();
        $archive = DirectoryArchive::decode(DirectoryArchive::encode($snapshot));
        $this->freshTarget();
        foreach ([null, base64_encode('{"tenant":"*"}'), base64_encode('not json')] as $settings) {
            $invalid = $archive['payload'];
            $invalid['tables']['identity_providers'][0]['type_settings'] = $settings;
            try {
                app(DirectoryTransfer::class)->import($archive['checksum'], $invalid, false);
                $this->fail('Unusable type settings were accepted.');
            } catch (InvalidArgumentException $refused) {
                $this->assertStringContainsString('unsupported identity provider', $refused->getMessage());
            }
        }
        app(DirectoryTransfer::class)->import($archive['checksum'], $archive['payload'], true);
        $this->assertSame(self::SETTINGS, IdentityProvider::query()->sole()->type_settings);
    }

    private function useSyntheticType(): void
    {
        $this->app->instance(ProviderTypes::class, new ProviderTypes([new AuthManagerType, new class implements ProviderType
        {
            public function key(): string
            {
                return 'synthetic';
            }

            public function label(): string
            {
                return 'Synthetic';
            }

            public function fields(): array
            {
                return [new ProviderField('tenant', 'Tenant', maxLength: 40, rules: ['regex:/\A[a-z-]+\z/']), new ProviderField('hint', 'Hint', required: false)];
            }

            public function issuerTemplate(): ?string
            {
                return null;
            }

            public function callbackIssuerPolicy(): ?string
            {
                return null;
            }

            public function clientSettings(IdentityProvider $provider): array
            {
                return ['scope' => 'synthetic:read', 'identity_path' => '/me'];
            }

            public function authorizationParameters(IdentityProvider $provider, bool $fresh): array
            {
                return ['tenant_hint' => $provider->type_settings['tenant'] ?? '', 'client_id' => 'never-replaced'];
            }

            public function validSubject(string $subject): bool
            {
                return str_starts_with($subject, 'tenant|');
            }

            public function subjectFrom(OAuthIdentity $identity): string
            {
                return 'tenant|'.$identity->subject;
            }

            public function emailVerifiedFrom(OAuthIdentity $identity): bool
            {
                return false;
            }

            public function linksAutomatically(): bool
            {
                return false;
            }

            public function refuse(IdentityProvider $provider, OAuthIdentity $identity, array $entries): ?ProviderRefusal
            {
                return $identity->subject === 'refused' ? new ProviderRefusal('Synthetic refusal') : null;
            }
        }]));
    }

    /** The upstream answers the next callback as this subject. */
    private function upstream(string $subject): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake([
            self::ISSUER.'/oauth/token' => Http::response(['access_token' => 'synthetic-token', 'token_type' => 'Bearer', 'expires_in' => 300, 'scope' => 'synthetic:read']),
            self::ISSUER.'/me' => Http::response(['sub' => $subject, 'name' => 'Synthetic Person', 'email' => 'person@'.self::DOMAIN, 'email_verified' => true]),
        ]);
    }

    /** @return array<string, string> the authorization request's query */
    private function start(): array
    {
        $this->post('/login/continue', ['email' => 'person@'.self::DOMAIN])->assertRedirect('/login');
        parse_str((string) parse_url((string) $this->post('/login/federation/start')->headers->get('Location'), PHP_URL_QUERY), $query);
        $this->assertArrayHasKey('state', $query);

        return $query;
    }

    private function upstreamCallback(string $state): TestResponse
    {
        return $this->get('/login/federation/upstream/callback?'.http_build_query(['code' => 'synthetic-code', 'state' => $state, 'iss' => self::ISSUER]));
    }

    /** @param array<string, mixed> $overrides */
    private function provider(array $overrides = []): IdentityProvider
    {
        return IdentityProvider::query()->forceCreate([...$this->input(), ...$overrides])->refresh();
    }

    private function rule(IdentityProvider $provider): SignInRule
    {
        $rule = SignInRule::query()->create(['identity_provider_id' => $provider->id, 'enabled' => true, 'mode' => 'preferred', 'upstream_prompt' => 'confirm', 'fallback_mode' => 'never']);
        DB::table('sign_in_rule_domains')->insert(['sign_in_rule_id' => $rule->id, 'domain' => self::DOMAIN, 'alias' => false]);

        return $rule;
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function input(array $overrides = []): array
    {
        $input = [
            'key' => 'upstream', 'display_name' => 'Synthetic upstream', 'type' => 'synthetic', 'type_settings' => self::SETTINGS, 'issuer' => self::ISSUER,
            'client_id' => 'synthetic-client', 'client_secret_reference' => 'upstream', 'enabled' => true, 'callback_issuer_policy' => 'required', ...$overrides,
        ];
        if (($overrides['type'] ?? 'synthetic') !== 'synthetic' && ! array_key_exists('type_settings', $overrides)) {
            unset($input['type_settings']);
        }

        return $input;
    }

    private function admin(): User
    {
        return User::factory()->create(['user_role' => 'admin']);
    }

    private function recent(User $actor): static
    {
        return $this->actingAs($actor)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $actor->credential_version,
            RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $actor->id, 'authenticated_at' => now()->timestamp],
        ]);
    }

    private function freshTarget(): void
    {
        config(['database.connections.federation-target' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '', 'foreign_key_constraints' => true]]);
        DB::setDefaultConnection('federation-target');
        config(['passport.connection' => 'federation-target']);
        $this->artisan('migrate', ['--database' => 'federation-target', '--force' => true])->assertSuccessful()->run();
    }

    protected function tearDown(): void
    {
        DB::setDefaultConnection('sqlite');
        DB::purge('federation-target');
        parent::tearDown();
    }
}
