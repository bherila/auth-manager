<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\ApiPersonalToken;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\ApiCatalog;
use BWH\AuthManager\Services\ApiAuthorization\PersonalTokens;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\OAuthTokenRevocationService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Testing\TestResponse;
use RuntimeException;
use Tests\Concerns\IssuesAgentTokens;
use Tests\TestCase;

final class ApiPersonalTokenTest extends TestCase
{
    use IssuesAgentTokens { setUp as agentSetUp; }
    use RefreshDatabase;
    use RequiresFederatedSignIn;

    private const REST = 'https://app.example.test/api';

    protected function setUp(): void
    {
        $this->agentSetUp();
        config(['auth-manager.api_catalog' => $this->catalog()]);
        $this->introspectionCredentials(['records', 'billing']);
    }

    private function catalog(array $restScopes = ['records:read', 'records:write'], bool $personal = true, array $requires = []): array
    {
        $records = $this->connectionApi('records', self::RESOURCE);
        $records['resources']['rest'] = ['identifier' => self::REST, 'scopes' => $restScopes, ...($requires ? ['requires' => $requires] : [])];
        $records['scopes'] += [
            'records:read' => ['description' => 'Read records'],
            'records:write' => ['description' => 'Change records', 'sensitive' => true],
        ];
        $records['policy']['personal_tokens'] = $personal
            ? ['enabled' => true, 'resource' => 'rest', 'lifetimes' => ['P30D', 'P90D']] : ['enabled' => false];

        return $this->agentCatalog(['records' => $records, 'billing' => $this->connectionApi('billing', 'https://billing.example.test/mcp')]);
    }

    private function create(array $changes = []): TestResponse
    {
        return $this->browser()->post('/settings/api-tokens', [
            'name' => 'Nightly export', 'api' => 'records', 'scopes' => ['records:read'], 'lifetime' => 'P30D', ...$changes,
        ]);
    }

    private function secret(TestResponse $response): string
    {
        $response->assertCreated()->assertHeader('Cache-Control', 'no-store, private');
        $this->assertMatchesRegularExpression('/data-token>(amp_[A-Za-z0-9]{48})</', $response->getContent());
        preg_match('/data-token>(amp_[A-Za-z0-9]{48})</', $response->getContent(), $match);

        return $match[1];
    }

    public function test_a_person_creates_a_token_shown_once_and_only_its_api_can_introspect_it(): void
    {
        $this->browser()->get('/settings/api-tokens')->assertOk()->assertHeader('Cache-Control', 'no-store, private')
            ->assertSee('Records')->assertSee('Change records (sensitive)')->assertSee(self::REST)
            ->assertDontSee('mcp:use')->assertDontSee('Billing');
        $token = $this->secret($this->create(['scopes' => ['records:write', 'records:read']]));
        $record = ApiPersonalToken::sole();
        $this->assertSame(hash('sha256', $token), $record->token_hash);
        $this->assertSame(['records:read', 'records:write'], $record->scopes);
        $this->assertSame(self::REST, $record->resource);
        $this->assertNull($record->last_used_at);
        $this->browser()->get('/settings/api-tokens')->assertOk()->assertSee('Nightly export')->assertDontSee($token);

        $this->introspect($token)->assertOk()->assertJson([
            'active' => true, 'sub' => 'OpaqueSubjectA', 'aud' => self::REST, 'resource' => self::REST,
            'scope' => 'records:read records:write', 'jti' => $record->id, 'exp' => $record->expires_at->getTimestamp(),
        ])->assertJsonMissingPath('client_id');
        $this->assertNotNull($record->fresh()->last_used_at);
        $this->introspect($token, 'billing')->assertExactJson(['active' => false]);
        $this->introspect('amp_'.str_repeat('a', 48))->assertExactJson(['active' => false]);

        $this->browser()->post('/settings/api-tokens/'.$record->id.'/revoke')->assertStatus(303);
        $this->introspect($token)->assertExactJson(['active' => false]);
        $this->assertDatabaseCount('api_personal_tokens', 0);
    }

    public function test_connection_scopes_other_offers_and_stale_sign_ins_are_refused(): void
    {
        foreach ([['scopes' => ['mcp:use']], ['scopes' => ['records:admin']], ['lifetime' => 'P365D'], ['api' => 'billing'], ['name' => '']] as $changes) {
            $this->create($changes)->assertStatus(422);
        }
        $this->assertDatabaseCount('api_personal_tokens', 0);

        $this->actingAs($this->owner)->withSession([AuthenticationContext::SESSION_KEY => [
            'user_id' => (string) $this->owner->id, 'auth_time' => now()->subHour()->timestamp, 'amr' => ['pwd'], 'acr' => 'single',
        ]]);
        $this->get('/settings/api-tokens')->assertOk()->assertSee('sign in again');
        $this->post('/settings/api-tokens', ['name' => 'x', 'api' => 'records', 'scopes' => ['records:read'], 'lifetime' => 'P30D'])
            ->assertStatus(303)->assertRedirect('/settings/api-tokens?max_age=900');
        $this->assertDatabaseCount('api_personal_tokens', 0);

        // The catalog refuses a personal-token resource that carries a connection scope.
        $records = $this->connectionApi('records', self::RESOURCE);
        $records['policy']['personal_tokens'] = ['enabled' => true, 'resource' => 'mcp', 'lifetimes' => ['P30D']];
        $loaded = ApiCatalog::load(self::ISSUER, null, json_encode(['catalog_version' => 1, 'source' => ['kind' => 'operator'], 'apis' => ['records' => $records]]));
        $this->assertSame(['records: invalid personal token resource or lifetime'], $loaded['errors']);

        config(['auth-manager.api_catalog' => $this->catalog(personal: false)]);
        $this->browser()->get('/settings/api-tokens')->assertOk()->assertSee('No API you can use offers personal tokens.');
        $this->create()->assertStatus(422);
    }

    public function test_a_resources_required_scopes_are_always_issued(): void
    {
        $early = $this->secret($this->create(['name' => 'Early', 'scopes' => ['records:write']]));
        config(['auth-manager.api_catalog' => $this->catalog(requires: ['records:read'])]);

        $this->browser()->get('/settings/api-tokens')->assertOk()
            ->assertSee('name="choices[records][scopes][]" value="records:read" checked', false)->assertSee('(required)');
        $this->create(['scopes' => ['records:write']])->assertStatus(422)->assertSee('Include every scope the API requires: records:read.');
        $token = $this->secret($this->create(['scopes' => ['records:write', 'records:read']]));
        $this->introspect($token)->assertJsonPath('scope', 'records:read records:write');

        // A token issued before the resource required the scope stops being active.
        $this->introspect($early)->assertExactJson(['active' => false]);
    }

    public function test_the_form_submits_only_the_chosen_apis_scopes_and_lifetime(): void
    {
        $this->browser()->get('/settings/api-tokens')->assertOk()
            ->assertSee('name="choices[records][lifetime]"', false)->assertDontSee('name="lifetime"', false);
        $this->secret($this->browser()->post('/settings/api-tokens', ['name' => 'Form', 'api' => 'records', 'choices' => [
            'billing' => ['scopes' => ['billing:read'], 'lifetime' => 'P30D'],
            'records' => ['scopes' => ['records:read'], 'lifetime' => 'P90D'],
            'zzz' => ['lifetime' => 'P365D'],
        ]]));
        $record = ApiPersonalToken::sole();
        $this->assertSame(['records:read'], $record->scopes);
        $this->assertEqualsWithDelta(now()->addDays(90)->timestamp, $record->expires_at->getTimestamp(), 5);
    }

    public function test_changes_to_the_account_or_the_catalog_end_a_token(): void
    {
        $token = $this->secret($this->create(['scopes' => ['records:read', 'records:write']]));
        $this->introspect($token)->assertJsonPath('active', true);

        config(['auth-manager.api_catalog' => $this->catalog(['records:read'])]);
        $this->introspect($token)->assertExactJson(['active' => false]);
        config(['auth-manager.api_catalog' => $this->catalog()]);
        $this->introspect($token)->assertJsonPath('active', true);
        config(['auth-manager.api_catalog' => $this->catalog(personal: false)]);
        $this->introspect($token)->assertExactJson(['active' => false]);
        config(['auth-manager.api_catalog' => $this->catalog()]);

        $this->owner->forceFill(['disabled_at' => now()])->save();
        $this->introspect($token)->assertExactJson(['active' => false]);
        $this->owner->forceFill(['disabled_at' => null])->save();
        $this->travel(31)->days();
        $this->introspect($token)->assertExactJson(['active' => false]);
        $this->travelBack();

        $this->introspect($token)->assertJsonPath('active', true);
        $this->owner->increment('credential_version');
        $this->introspect($token)->assertExactJson(['active' => false]);

        // An administrator's revocation of everything the person holds removes the tokens too.
        app(OAuthTokenRevocationService::class)->forSubject((string) $this->owner->id);
        $this->assertDatabaseCount('api_personal_tokens', 0);
    }

    public function test_each_person_has_a_token_limit(): void
    {
        for ($i = 0; $i < 25; $i++) {
            ApiPersonalToken::forceCreate([
                'user_id' => $this->owner->id, 'name' => 'Token '.$i, 'api' => 'records', 'resource' => self::REST,
                'scopes' => ['records:read'], 'token_hash' => hash('sha256', (string) $i), 'credential_version' => 0,
                'recovery_epoch' => 1, 'expires_at' => now()->addDay(),
            ]);
        }
        $this->browser()->get('/settings/api-tokens')->assertOk()->assertSee('Revoke one to create another.');
        $this->create()->assertStatus(422)->assertSee('Revoke a token before creating another.');
        $this->assertDatabaseCount('api_personal_tokens', 25);
    }

    public function test_creation_and_revocation_are_audited_without_the_token_or_its_name(): void
    {
        $this->create(['scopes' => ['records:admin']])->assertStatus(422);
        $this->assertDatabaseMissing(AuthAuditLog::class, ['event' => PersonalTokens::CREATED_EVENT]);
        $token = $this->secret($this->create(['scopes' => ['records:write', 'records:read']]));
        $record = ApiPersonalToken::sole();
        $details = ['api' => 'records', 'record_id' => $record->id, 'scopes' => ['records:read', 'records:write'],
            'expires_at' => $record->expires_at->toIso8601String()];
        $created = AuthAuditLog::where('event', PersonalTokens::CREATED_EVENT)->sole();
        $this->assertEquals([...$details, 'lifetime' => 'P30D'], $created->metadata);

        // Another person's attempt, and a second one by the owner, change nothing and record nothing.
        $owner = $this->owner;
        $this->owner = User::factory()->create(['user_role' => 'user']);
        $this->browser()->post('/settings/api-tokens/'.$record->id.'/revoke')->assertStatus(303);
        $this->assertDatabaseCount('api_personal_tokens', 1);
        $this->owner = $owner;
        $this->browser()->post('/settings/api-tokens/'.$record->id.'/revoke')->assertStatus(303);
        $this->browser()->post('/settings/api-tokens/'.$record->id.'/revoke')->assertStatus(303);
        $revoked = AuthAuditLog::where('event', PersonalTokens::REVOKED_EVENT)->sole();
        $this->assertEquals($details, $revoked->metadata);

        foreach ([$created, $revoked] as $event) {
            $this->assertTrue($event->succeeded);
            $this->assertSame([(int) $owner->id, (int) $owner->id], [(int) $event->user_id, (int) $event->acting_user_id]);
            foreach ([$token, hash('sha256', $token), 'Nightly export'] as $private) {
                $this->assertStringNotContainsString($private, $event->toJson());
            }
        }
    }

    public function test_a_change_that_cannot_be_audited_does_not_happen(): void
    {
        $this->create()->assertCreated();
        AuthAuditLog::creating(static fn () => throw new RuntimeException('The audit log is unavailable.'));
        $this->create()->assertStatus(500);
        $this->browser()->post('/settings/api-tokens/'.ApiPersonalToken::sole()->id.'/revoke')->assertStatus(500);
        $this->assertDatabaseCount('api_personal_tokens', 1);
    }

    public function test_the_account_pages_link_to_each_other_only_where_they_apply(): void
    {
        $connections = 'href="'.route('auth-manager.agents.connections').'"';
        $tokens = 'href="'.route('auth-manager.api-tokens.index').'"';
        $this->browser()->get('/settings')->assertOk()->assertSee($connections, false)->assertSee($tokens, false);
        $this->browser()->get('/oauth/agents/connections')->assertOk()->assertSee($tokens, false)->assertSee('data-provider-shell', false);
        $this->browser()->get('/settings/api-tokens')->assertOk()->assertSee($connections, false)->assertSee('data-provider-shell', false);

        config(['auth-manager.api_catalog' => $this->catalog(personal: false)]);
        $this->browser()->get('/settings')->assertOk()->assertSee($connections, false)->assertDontSee($tokens, false);
        $this->browser()->get('/oauth/agents/connections')->assertOk()->assertDontSee($tokens, false);

        config(['auth-manager.api_agents' => false]);
        $this->browser()->get('/settings')->assertOk()->assertDontSee($connections, false)->assertDontSee($tokens, false);
    }

    public function test_a_token_stops_working_when_a_required_sign_in_is_older_than_its_window(): void
    {
        $token = $this->secret($this->create());
        [, , $link] = $this->requireFederation(User::query()->findOrFail(ApiPersonalToken::sole()->user_id));
        $link->forceFill(['window_renewed_at' => now()->subDays(7)->addMinute()])->save();

        $this->introspect($token)->assertJsonPath('active', true);
        $this->travel(2)->minutes();
        $this->introspect($token)->assertExactJson(['active' => false]);
    }
}
