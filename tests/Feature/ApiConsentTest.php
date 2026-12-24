<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\ApiConsent;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\AgentAccess;
use BWH\AuthManager\Services\ApiAuthorization\ApiConsents;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Services\OAuthTokenRevocationService;
use Closure;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use RuntimeException;
use Tests\Concerns\IssuesAgentTokens;
use Tests\TestCase;

final class ApiConsentTest extends TestCase
{
    use IssuesAgentTokens {
        setUp as agentSetUp;
    }
    use RefreshDatabase;

    private const OTHER_CALLBACK = 'https://second.example.test/return';

    protected function setUp(): void
    {
        $this->agentSetUp();
        $this->scopedCatalog();
    }

    /** One MCP resource that requires the connection scope and offers two more. */
    private function scopedCatalog(array $policy = [], ?string $readText = null): void
    {
        $api = $this->connectionApi('records', self::RESOURCE);
        $api['resources']['mcp']['scopes'] = ['mcp:use', 'records:read', 'records:write'];
        $api['scopes'] += [
            'records:read' => ['description' => $readText ?? 'Read your records'],
            'records:write' => ['description' => 'Change your records', 'sensitive' => true],
        ];
        $api['policy'] = [...$api['policy'], ...$policy];
        config(['auth-manager.api_catalog' => $this->agentCatalog(['records' => $api])]);
    }

    private function screen(array $changes = []): TestResponse
    {
        return $this->browser()->get($this->authorize($changes));
    }

    /** Approve on the consent screen, which must be shown. */
    private function approve(array $changes): void
    {
        $nonce = $this->screen($changes)->assertOk()->viewData('nonce');
        $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'approve'])->assertStatus(303);
    }

    /** Register a client that may return to either of two unrelated hosts. */
    private function twoRedirects(): void
    {
        $this->client = $this->postJson('/oauth/agents/register', [
            'client_name' => 'My agent', 'redirect_uris' => [self::CALLBACK, self::OTHER_CALLBACK],
        ])->assertCreated()->json('client_id');
    }

    private function claims(array $tokens): object
    {
        return JWT::decode($tokens['access_token'], JWK::parseKey($this->getJson('/.well-known/jwks.json')->json('keys.0')));
    }

    public function test_the_screen_shows_catalog_text_and_one_approval_covers_later_requests(): void
    {
        $this->getJson('/.well-known/oauth-authorization-server')
            ->assertJsonPath('scopes_supported', ['mcp:use', 'records:read', 'records:write']);

        $this->screen(['scope' => 'mcp:use records:write'])->assertOk()
            ->assertSee('Records')->assertSee('belongs to', false)
            ->assertSee('Change your records')->assertSee('data-sensitive', false)->assertSee('Required to connect.')
            ->assertSee('client.example.test')->assertSee('registered itself automatically')
            ->assertDontSee('Read your records');

        // An omitted scope asks for what the resource requires, and nothing more.
        $tokens = $this->exchange($this->code(['scope' => null]))->assertOk()->assertJsonPath('scope', 'mcp:use')->json();
        $this->assertSame('mcp:use', $this->claims($tokens)->scope);
        $consent = ApiConsent::sole();
        $this->assertSame(['mcp:use'], $consent->scopes);
        $this->assertNotNull($consent->last_used_at);

        // The same request no longer shows the screen; prompt=consent asks again.
        $this->screen(['scope' => null])->assertStatus(303)->assertHeader('Location');
        $this->screen(['scope' => null, 'prompt' => 'consent'])->assertOk();

        // More scopes ask again, and the record keeps both decisions.
        $this->screen(['scope' => 'records:read mcp:use'])->assertOk()->assertSee('Read your records');
        $tokens = $this->exchange($this->code(['scope' => 'records:read mcp:use records:read']))->assertOk()->json();
        $this->assertSame('mcp:use records:read', $this->claims($tokens)->scope);
        $this->assertSame(['mcp:use', 'records:read'], ApiConsent::sole()->scopes);
        $this->screen(['scope' => 'mcp:use'])->assertStatus(303);

        // A token request may repeat the grant's scopes but not change them.
        $this->renew($tokens, ['scope' => 'mcp:use'])->assertBadRequest()->assertJsonPath('error', 'invalid_scope');
        $tokens = $this->renew($tokens, ['scope' => 'records:read mcp:use'])->assertOk()->assertJsonPath('scope', 'mcp:use records:read')->json();
        $this->renew($tokens)->assertOk();
    }

    public function test_scopes_outside_the_resource_or_without_the_connection_scope_are_refused(): void
    {
        foreach (['records:read', 'mcp:use identity:read', 'mcp:use records:delete', 'mcp:use  records:read records:'] as $scope) {
            $this->screen(['scope' => $scope])->assertBadRequest()->assertJsonPath('error', 'invalid_scope');
        }
        $this->assertDatabaseCount('api_consents', 0);
        // Registering for scopes the instance does not offer, or without the connection scope, is refused.
        $this->postJson('/oauth/agents/register', ['client_name' => 'Other', 'redirect_uris' => [self::CALLBACK], 'scope' => 'records:read'])
            ->assertBadRequest();
        $this->postJson('/oauth/agents/register', ['client_name' => 'Other', 'redirect_uris' => [self::CALLBACK], 'scope' => 'mcp:use other:scope'])
            ->assertBadRequest();
        $this->postJson('/oauth/agents/register', ['client_name' => 'Other', 'redirect_uris' => [self::CALLBACK], 'scope' => 'mcp:use records:read'])
            ->assertCreated();
    }

    public function test_changed_consent_text_asks_again_and_ends_old_grants(): void
    {
        $tokens = $this->exchange($this->code(['scope' => 'mcp:use records:read']))->assertOk()->json();
        $this->scopedCatalog(readText: 'Read and export your records');
        $this->renew($tokens)->assertBadRequest();
        $this->screen(['scope' => 'mcp:use records:read'])->assertOk()->assertSee('Read and export your records');
        // Text for a scope the person never consented to does not matter to this consent.
        $this->exchange($this->code(['scope' => 'mcp:use records:read']))->assertOk();
        $this->scopedCatalog(readText: 'Read and export your records', policy: ['refresh_idle' => 'P10D']);
        $this->screen(['scope' => 'mcp:use records:read'])->assertStatus(303);
    }

    public function test_a_connection_survives_catalog_changes_it_does_not_stand_on(): void
    {
        $tokens = $this->exchange($this->code(['scope' => 'mcp:use records:read']))->assertOk()->json();
        $change = function (Closure $edit): void {
            $api = config('auth-manager.api_catalog.apis.records');
            $edit($api);
            config(['auth-manager.api_catalog.apis.records' => $api]);
        };
        foreach ([
            static function (array &$api): void {
                $api['fragment'] = ['sha256' => str_repeat('c', 64)];
            },
            static function (array &$api): void {
                $api['scopes']['records:write']['description'] = 'Change any record';
            },
            static function (array &$api): void {
                $api['resources']['mcp']['scopes'] = ['mcp:use', 'records:read'];
            },
            static function (array &$api): void {
                $api['resources']['rest'] = ['identifier' => self::RESOURCE.'/rest', 'scopes' => ['records:read'], 'requires' => []];
            },
            static function (array &$api): void {
                $api['lifetimes']['idle'] = 3600;
            },
        ] as $edit) {
            $change($edit);
            $tokens = $this->renew($tokens)->assertOk()->json();
        }

        // What it does stand on ends it: a scope it carries, one it lacks and now needs, who decides,
        // which application owns the API, and the time it may last.
        $catalog = config('auth-manager.api_catalog');
        foreach ([
            static function (array &$api): void {
                $api['resources']['mcp']['scopes'] = ['mcp:use'];
            },
            static function (array &$api): void {
                $api['resources']['mcp']['requires'][] = 'records:write';
            },
            static function (array &$api): void {
                $api['policy']['user_access'] = 'granted';
            },
            static function (array &$api): void {
                $api['application'] = 'other';
            },
            static function (array &$api): void {
                $api['lifetimes']['absolute'] = 0;
            },
        ] as $edit) {
            $tokens = $this->exchange($this->code(['scope' => 'mcp:use records:read']))->assertOk()->json();
            $before = ApiGrant::count();
            $change($edit);
            $this->renew($tokens)->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
            $this->assertSame($before - 1, ApiGrant::count());
            config(['auth-manager.api_catalog' => $catalog]);
        }
    }

    public function test_an_approval_needs_the_catalog_entry_the_screen_showed(): void
    {
        $nonce = $this->screen(['scope' => 'mcp:use records:read'])->assertOk()->viewData('nonce');
        $this->scopedCatalog(readText: 'Read and export your records');
        $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'approve'])->assertForbidden();
        $this->assertDatabaseCount('api_consents', 0);
    }

    public function test_a_grant_with_the_earlier_policy_hash_renews_once_and_moves_to_the_new_one(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        $entry = AgentAccess::entryHash('records', config('auth-manager.api_catalog.apis.records'));
        ApiGrant::query()->update(['policy_hash' => $entry]);
        $tokens = $this->renew($tokens)->assertOk()->json();
        $this->assertNotSame($entry, ApiGrant::sole()->policy_hash);

        // Until then any change to the entry still ends it, as it did when it was approved.
        ApiGrant::query()->update(['policy_hash' => $entry]);
        config(['auth-manager.api_catalog.apis.records.fragment' => ['sha256' => str_repeat('c', 64)]]);
        $this->renew($tokens)->assertBadRequest();
    }

    public function test_disconnecting_revokes_the_consent_and_its_grants_and_is_audited(): void
    {
        $tokens = $this->exchange($this->code(['scope' => 'mcp:use records:read']))->assertOk()->json();
        $second = $this->exchange($this->code(['scope' => 'mcp:use records:read']))->assertOk()->json();
        $this->get('/oauth/agents/connections')->assertOk()->assertSee('My agent')->assertSee('Records')
            ->assertSee('Read your records')->assertSee('Last used');
        $consent = ApiConsent::sole();

        // Another person cannot disconnect it.
        $owner = $this->owner;
        $this->owner = User::factory()->create(['user_role' => 'user']);
        $this->browser()->post('/oauth/agents/connections/'.$consent->id.'/revoke')->assertStatus(303);
        $this->assertNull($consent->fresh()->revoked_at);
        $this->owner = $owner;

        $this->browser()->post('/oauth/agents/connections/'.$consent->id.'/revoke')->assertStatus(303);
        $this->assertDatabaseCount('api_grants', 0);
        $this->renew($tokens)->assertBadRequest();
        $this->renew($second)->assertBadRequest();
        $audit = AuthAuditLog::where('event', ApiConsents::REVOKED_EVENT)->sole();
        $this->assertSame(['client_id' => $this->client, 'api' => 'records'], $audit->metadata);
        $this->assertSame((int) $owner->id, (int) $audit->user_id);
        // Its last API gone, the registration is removed too.
        $this->assertDatabaseMissing('api_agents', ['id' => $this->client]);
        $this->assertDatabaseCount('api_consents', 0);
    }

    public function test_a_disconnect_that_cannot_be_audited_does_not_happen(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        $consent = ApiConsent::sole();
        AuthAuditLog::creating(static function (AuthAuditLog $log): void {
            if ($log->event === ApiConsents::REVOKED_EVENT) {
                throw new RuntimeException('The audit log is unavailable.');
            }
        });
        $this->browser()->post('/oauth/agents/connections/'.$consent->id.'/revoke')->assertStatus(500);
        $this->assertNull($consent->fresh()->revoked_at);
        $this->renew($tokens)->assertOk();
    }

    public function test_disconnecting_one_api_keeps_the_registration_for_another(): void
    {
        $billing = $this->connectionApi('billing', 'https://billing.example.test/mcp');
        $catalog = config('auth-manager.api_catalog');
        $catalog['apis']['billing'] = $this->agentCatalog(['billing' => $billing])['apis']['billing'];
        config(['auth-manager.api_catalog' => $catalog]);
        RegisteredApplication::create(['key' => 'billing', 'name' => 'Billing', 'launch_url' => 'https://billing.example.test', 'enabled' => true]);

        $this->exchange($this->code())->assertOk();
        $other = $this->exchange($this->code(['resource' => 'https://billing.example.test/mcp']), ['resource' => 'https://billing.example.test/mcp'])->assertOk()->json();
        $this->assertDatabaseCount('api_consents', 2);
        $records = ApiConsent::where('api', 'records')->sole();
        $this->browser()->post('/oauth/agents/connections/'.$records->id.'/revoke')->assertStatus(303);
        $this->assertNotNull($records->fresh()->revoked_at);
        $this->assertDatabaseHas('api_agents', ['id' => $this->client]);
        $this->renew($other)->assertOk();
        $this->screen()->assertOk();
    }

    public function test_binding_removes_consents_other_people_gave_the_registration(): void
    {
        $owner = $this->owner;
        $this->owner = User::factory()->create(['user_role' => 'user']);
        $this->code();
        $this->owner = $owner;
        $this->exchange($this->code())->assertOk();
        $this->assertSame([(int) $owner->id], ApiConsent::pluck('user_id')->map(fn ($id) => (int) $id)->all());
    }

    public function test_an_approval_is_refused_once_someone_else_owns_the_registration(): void
    {
        $nonce = $this->consent();
        $other = User::factory()->make(['user_role' => 'user']);
        $other->forceFill(['subject' => 'OpaqueSubjectB'])->save();
        DB::table('api_agents')->where('id', $this->client)->update(['user_id' => $other->id]);
        $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'approve'])->assertForbidden();
        $this->assertDatabaseCount('api_consents', 0);
    }

    public function test_consent_covers_only_the_redirect_uri_it_was_given_for(): void
    {
        $this->twoRedirects();
        $this->approve(['scope' => 'mcp:use records:read']);
        $this->screen(['scope' => 'mcp:use records:read'])->assertStatus(303);
        $this->assertDatabaseCount('api_grants', 2);

        // The registration's other host was not approved, so the person is asked and no code is issued.
        $other = ['redirect_uri' => self::OTHER_CALLBACK, 'scope' => 'mcp:use records:read'];
        $this->screen($other)->assertOk()->assertSee('second.example.test');
        $this->assertDatabaseCount('api_grants', 2);

        // Once it is, both are remembered.
        $this->approve($other);
        $location = $this->screen($other)->assertStatus(303)->headers->get('Location');
        $this->assertStringStartsWith(self::OTHER_CALLBACK.'?code=', $location);
        $this->screen(['scope' => 'mcp:use records:read'])->assertStatus(303);
        $this->assertEqualsCanonicalizing([self::CALLBACK, self::OTHER_CALLBACK], array_keys(ApiConsent::sole()->redirects));

        // A consent recorded without its redirect asks again, and keeps its connections.
        ApiConsent::query()->update(['redirects' => null]);
        $this->screen(['scope' => 'mcp:use records:read'])->assertOk();
        $this->assertSame(['mcp:use', 'records:read'], ApiConsent::sole()->scopes);
    }

    public function test_scopes_approved_at_one_redirect_uri_are_not_lent_to_another(): void
    {
        $this->twoRedirects();
        $other = ['redirect_uri' => self::OTHER_CALLBACK];
        $this->approve(['scope' => 'mcp:use records:write']);
        $this->approve([...$other, 'scope' => 'mcp:use records:read']);
        $this->assertSame(['mcp:use', 'records:read', 'records:write'], ApiConsent::sole()->scopes);

        $this->screen([...$other, 'scope' => 'mcp:use records:write'])->assertOk()->assertSee('Change your records');
        $this->screen([...$other, 'scope' => 'mcp:use records:read records:write'])->assertOk();
        $this->screen(['scope' => 'mcp:use records:read'])->assertOk()->assertSee('Read your records');
        $this->assertDatabaseCount('api_grants', 2);
        $this->screen([...$other, 'scope' => 'mcp:use records:read'])->assertStatus(303);
        $this->screen([...$other, 'scope' => 'mcp:use'])->assertStatus(303);
        $this->screen(['scope' => 'mcp:use records:write'])->assertStatus(303);
    }

    public function test_reconnecting_after_a_disconnect_restores_only_the_redirect_uri_approved_again(): void
    {
        $this->twoRedirects();
        $other = ['redirect_uri' => self::OTHER_CALLBACK];
        $this->approve([]);
        $this->approve($other);
        $this->post('/oauth/agents/connections/'.ApiConsent::sole()->id.'/revoke')->assertStatus(303);
        $this->assertNotNull(ApiConsent::sole()->revoked_at);

        $this->screen()->assertOk();
        $this->screen($other)->assertOk();
        $this->assertDatabaseCount('api_grants', 0);
        $this->approve([]);
        $this->screen()->assertStatus(303);
        $this->screen($other)->assertOk();
        $this->assertSame([self::CALLBACK => ['mcp:use']], ApiConsent::sole()->redirects);
    }

    public function test_each_issued_code_is_audited_once_and_says_when_no_screen_was_shown(): void
    {
        $reasons = static fn (): array => AuthAuditLog::where('auth_method', 'oauth_authorize')->orderBy('id')->pluck('reason')->all();
        $this->screen()->assertOk();
        $this->assertSame([], $reasons());
        $this->approve([]);
        $this->assertSame([null], $reasons());
        $this->screen()->assertStatus(303);
        $this->assertSame([null, ApiConsents::ALREADY_GIVEN], $reasons());
        $audit = AuthAuditLog::where('reason', ApiConsents::ALREADY_GIVEN)->sole();
        $this->assertSame(AuthAuditLog::EVENT_LOGIN_SUCCEEDED, $audit->event);
        $this->assertTrue($audit->succeeded);
        $this->assertSame((int) $this->owner->id, (int) $audit->user_id);
        $this->assertSame($this->owner->email, $audit->email);
        $this->assertSame(['client_id' => $this->client, 'api' => 'records'], $audit->metadata);

        // Showing a screen or refusing issues no code, so neither is recorded.
        $this->screen(['prompt' => 'consent'])->assertOk();
        $this->screen(['scope' => 'mcp:use records:read'])->assertOk();
        $this->screen(['redirect_uri' => self::OTHER_CALLBACK])->assertBadRequest();
        $this->scopedCatalog(['user_access' => 'granted']);
        $this->screen()->assertForbidden();
        $this->assertCount(2, $reasons());
        $this->assertDatabaseCount('api_grants', 2);
    }

    public function test_prompt_is_a_list_and_consent_in_it_is_kept_through_a_sign_in(): void
    {
        $this->approve([]);
        $this->screen()->assertStatus(303);
        $this->screen(['prompt' => 'consent select_account'])->assertOk();

        // Without a recorded sign-in the person signs in first, and is then still asked.
        $location = $this->actingAs($this->owner)->withSession([AuthenticationContext::SESSION_KEY => null])
            ->get($this->authorize(['prompt' => 'consent']))->assertRedirect()->headers->get('Location');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        $this->assertSame('consent login', $query['prompt']);
    }

    public function test_a_consent_from_before_a_restore_asks_again(): void
    {
        $this->approve(['scope' => 'mcp:use records:read']);
        $this->screen(['scope' => 'mcp:use'])->assertStatus(303);

        config(['auth-manager.recovery.epoch' => 2]);
        $this->approve(['scope' => 'mcp:use']);
        // The restored consent does not lend its scopes to the new one.
        $this->assertSame(['mcp:use'], ApiConsent::sole()->scopes);
        $this->screen(['scope' => 'mcp:use'])->assertStatus(303);
        $this->screen(['scope' => 'mcp:use records:read'])->assertOk();
    }

    public function test_a_registration_reports_only_the_scopes_the_client_named(): void
    {
        $register = fn (array $more): TestResponse => $this->postJson('/oauth/agents/register', ['client_name' => 'My agent', 'redirect_uris' => [self::CALLBACK], ...$more])->assertCreated();
        $register([])->assertJsonMissingPath('scope');
        $register(['scope' => 'mcp:use records:read'])->assertJsonPath('scope', 'mcp:use records:read');
    }

    public function test_a_loopback_client_is_always_asked(): void
    {
        $loopback = 'http://127.0.0.1:5123/callback';
        $this->client = $this->postJson('/oauth/agents/register', ['client_name' => 'My agent', 'redirect_uris' => [$loopback]])
            ->assertCreated()->json('client_id');
        foreach ([1, 2] as $attempt) {
            $nonce = $this->browser()->get($this->authorize(['redirect_uri' => $loopback]))->assertOk()->viewData('nonce');
            $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'approve'])->assertStatus(303);
        }
        // Its port may change each time, so no redirect URI is remembered for it.
        $this->assertSame([], ApiConsent::sole()->redirects);
    }

    public function test_first_party_skip_never_applies_to_a_dynamic_client(): void
    {
        $this->scopedCatalog(['first_party_consent_skip' => true]);
        $this->screen()->assertOk()->assertSee('name="decision"', false);
    }

    public function test_granted_access_is_required_before_consent_is_shown(): void
    {
        $this->scopedCatalog(['user_access' => 'granted']);
        $this->screen()->assertForbidden();

        $client = (string) Str::uuid();
        DB::table('oauth_clients')->insert([
            'id' => $client, 'name' => 'Records', 'secret' => null, 'redirect_uris' => json_encode([self::RESOURCE]),
            'grant_types' => json_encode(['authorization_code', 'refresh_token']), 'revoked' => false,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        RegisteredApplication::where('key', 'records')->sole()->clients()->attach($client);
        app(OAuthClientGrantService::class)->grant((string) $this->owner->id, $client);
        $this->screen()->assertOk();
    }

    public function test_a_grant_from_before_consent_records_gains_one_at_renewal(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        ApiConsent::query()->delete();
        ApiGrant::query()->update(['scopes' => null]);
        $this->get('/oauth/agents/connections')->assertOk()->assertSee('My agent')->assertSee(self::RESOURCE);
        $this->introspectionCredentials(['records']);
        $this->introspect($tokens['access_token'])->assertJsonPath('active', true);

        $tokens = $this->renew($tokens)->assertOk()->assertJsonPath('scope', 'mcp:use')->json();
        $this->assertSame(['mcp:use'], ApiConsent::sole()->scopes);
        $this->introspect($tokens['access_token'])->assertJsonPath('active', true);
        // From then on its tokens stand on that consent, also at introspection.
        $this->assertSame(['mcp:use'], ApiGrant::sole()->scopes);
        $consent = ApiConsent::sole();
        $text = $consent->text_hash;
        $consent->forceFill(['text_hash' => str_repeat('0', 64)])->save();
        $this->introspect($tokens['access_token'])->assertExactJson(['active' => false]);
        $consent->forceFill(['text_hash' => $text])->save();
        $this->screen()->assertStatus(303);

        // A revoked consent is not recreated for an unrecorded grant.
        $tokens = $this->exchange($this->code())->assertOk()->json();
        ApiConsent::query()->update(['revoked_at' => now()]);
        ApiGrant::query()->update(['scopes' => null]);
        $this->renew($tokens)->assertBadRequest();
    }

    public function test_revoking_everything_a_person_holds_asks_for_consent_again(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        $this->assertTrue(app(OAuthTokenRevocationService::class)->forSubject((string) $this->owner->id));
        $this->renew($tokens)->assertBadRequest();
        $this->assertNotNull(ApiConsent::sole()->revoked_at);
        $this->screen()->assertOk();
    }

    public function test_revoked_consents_are_pruned_after_ninety_days(): void
    {
        $this->exchange($this->code())->assertOk();
        $consent = ApiConsent::sole();
        $consent->forceFill(['revoked_at' => now()->subDays(91)])->save();
        ApiConsents::prune();
        $this->assertDatabaseCount('api_consents', 0);
    }
}
