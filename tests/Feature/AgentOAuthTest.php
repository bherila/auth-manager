<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\ApiCatalog;
use BWH\AuthManager\Services\ApiAuthorization\ApiSigningKeys;
use BWH\AuthManager\Services\AuthenticationContext;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Passport;
use Tests\TestCase;

final class AgentOAuthTest extends TestCase
{
    use RefreshDatabase;

    private const ISSUER = 'https://login.example.test';

    private const RESOURCE = 'https://app.example.test/mcp';

    private const CALLBACK = 'https://client.example.test/callback?app=records';

    private string $client;

    private string $verifier;

    private User $owner;

    private string $directory;

    private ?string $prior;

    protected function setUp(): void
    {
        $before = $_ENV['AUTH_MANAGER_API_AGENTS'] ?? null;
        $_ENV['AUTH_MANAGER_API_AGENTS'] = 'true';
        try {
            parent::setUp();
        } finally {
            unset($_ENV['AUTH_MANAGER_API_AGENTS']);
            if ($before !== null) {
                $_ENV['AUTH_MANAGER_API_AGENTS'] = $before;
            }
        }
        $this->withoutVite();
        $this->directory = sys_get_temp_dir().'/api-'.Str::uuid();
        $this->prior = Passport::$keyPath;
        Passport::loadKeysFrom($this->directory);
        $keys = new ApiSigningKeys;
        $keys->activate($keys->generate(), true);
        config(['auth-manager.issuer' => self::ISSUER, 'auth-manager.recovery.high_water_guard' => false,
            'auth-manager.api_catalog' => ApiCatalog::load(self::ISSUER, null, json_encode([
                'catalog_version' => 1, 'source' => ['kind' => 'operator'],
                'apis' => ['records' => [
                    'application' => 'records', 'name' => 'Records', 'enabled' => true,
                    'default_resource' => 'mcp',
                    'resources' => ['mcp' => ['identifier' => self::RESOURCE, 'scopes' => ['mcp:use'], 'requires' => ['mcp:use']]],
                    'scopes' => ['mcp:use' => ['description' => 'Read file metadata', 'connection' => true]],
                    'policy' => ['user_access' => 'open', 'dynamic_registration' => true, 'first_party_consent_skip' => false],
                    'fragment' => ['sha256' => str_repeat('b', 64)],
                ]],
            ])),
        ]);
        RegisteredApplication::create(['key' => 'records', 'name' => 'Records', 'launch_url' => self::RESOURCE, 'enabled' => true]);
        $this->owner = User::factory()->make(['user_role' => 'user']);
        $this->owner->forceFill(['subject' => 'OpaqueSubjectA'])->save();
        $this->verifier = Str::random(64);
        $this->client = $this->postJson('/oauth/agents/register', [
            'client_name' => 'My agent', 'redirect_uris' => [self::CALLBACK],
        ])->assertCreated()->assertJsonPath('token_endpoint_auth_method', 'none')->json('client_id');
    }

    protected function tearDown(): void
    {
        Passport::$keyPath = $this->prior;
        File::deleteDirectory($this->directory);
        parent::tearDown();
    }

    private function authorize(array $changes = []): string
    {
        return '/oauth/agents/authorize?'.http_build_query([
            'client_id' => $this->client, 'response_type' => 'code', 'redirect_uri' => self::CALLBACK,
            'code_challenge_method' => 'S256', 'scope' => 'mcp:use', 'state' => 'abc&123',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $this->verifier, true)), '+/', '-_'), '='),
            'resource' => self::RESOURCE, ...$changes,
        ]);
    }

    private function browser(): static
    {
        return $this->actingAs($this->owner)->withSession([AuthenticationContext::SESSION_KEY => [
            'user_id' => (string) $this->owner->id, 'auth_time' => now()->timestamp, 'amr' => ['pwd'], 'acr' => 'single',
        ]]);
    }

    private function consent(): string
    {
        return $this->browser()->get($this->authorize())->assertOk()
            ->assertHeader('X-Frame-Options', 'DENY')->assertSee('My agent')->assertSee(self::CALLBACK)
            ->assertSee('Read file metadata')->assertSee('name="decision"', false)->viewData('nonce');
    }

    private function code(): string
    {
        $nonce = $this->consent();
        $response = $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'approve'])
            ->assertStatus(303);
        $url = $response->headers->get('Location');
        $this->assertStringStartsWith(self::CALLBACK.'&', $url);
        parse_str(parse_url($url, PHP_URL_QUERY), $query);
        $this->assertSame('abc&123', $query['state']);
        $this->assertSame(self::ISSUER, $query['iss']);

        return $query['code'];
    }

    private function exchange(string $code, array $changes = []): TestResponse
    {
        return $this->post('/oauth/agents/token', [
            'client_id' => $this->client, 'grant_type' => 'authorization_code', 'code' => $code,
            'code_verifier' => $this->verifier, 'resource' => self::RESOURCE,
            'redirect_uri' => self::CALLBACK, ...$changes,
        ], ['Content-Type' => 'application/x-www-form-urlencoded']);
    }

    private function renew(array $tokens, array $changes = []): TestResponse
    {
        return $this->post('/oauth/agents/token', [
            'client_id' => $this->client, 'grant_type' => 'refresh_token', 'refresh_token' => $tokens['refresh_token'], ...$changes,
        ], ['Content-Type' => 'application/x-www-form-urlencoded']);
    }

    public function test_agent_grant_is_scoped_to_one_app_and_renews_after_access_expiry(): void
    {
        $this->getJson('/.well-known/oauth-authorization-server')->assertOk()->assertJsonPath('jwks_uri', self::ISSUER.'/.well-known/jwks.json');
        $key = $this->getJson('/.well-known/jwks.json')->assertOk()->json('keys.0');
        $code = $this->code();
        $this->exchange($code, ['code_verifier' => Str::random(64)])->assertBadRequest();
        $tokens = $this->exchange($code)->assertOk()->assertJsonPath('expires_in', 300)->json();
        $claims = JWT::decode($tokens['access_token'], JWK::parseKey($key));
        $this->assertSame(self::RESOURCE, $claims->aud);
        $this->assertSame(self::ISSUER, $claims->iss);
        $this->assertSame('mcp:use', $claims->scope);
        $this->assertSame('OpaqueSubjectA', $claims->sub);
        $this->assertDatabaseHas('api_agents', ['id' => $this->client, 'user_id' => $this->owner->id]);
        $this->travel(31)->minutes();
        $this->renew($tokens, ['resource' => self::ISSUER])->assertBadRequest();
        $this->renew($tokens, ['scope' => 'identity:read'])->assertBadRequest();
        $new = $this->renew($tokens)->assertOk()->json();
        $this->assertNotSame($tokens['refresh_token'], $new['refresh_token']);
        $this->renew($tokens)->assertBadRequest();
        $this->renew($new)->assertBadRequest();
        $this->assertDatabaseCount('api_grants', 0);
    }

    public function test_untrusted_redirects_wrong_scopes_and_denial_issue_no_code(): void
    {
        $this->browser();
        foreach ([
            ['redirect_uri' => self::CALLBACK.'x'], ['code_challenge_method' => 'plain'],
            ['scope' => 'identity:read'], ['resource' => self::ISSUER.'/elsewhere'],
        ] as $changes) {
            $this->get($this->authorize($changes))->assertBadRequest()->assertHeaderMissing('Location');
        }
        $nonce = $this->consent();
        $response = $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'deny'])->assertStatus(303);
        $this->assertStringContainsString('error=access_denied', $response->headers->get('Location'));
        $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'approve'])->assertForbidden();
        $this->assertDatabaseCount('api_grants', 0);
    }

    public function test_outage_preserves_the_refresh_token_and_generation_change_ends_the_grant(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        config(['auth-manager.api_catalog.apis.records.enabled' => false]);
        $this->renew($tokens)->assertStatus(503)->assertHeader('Retry-After', '60');
        config(['auth-manager.api_catalog.apis.records.enabled' => true]);
        $renewed = $this->renew($tokens)->assertOk()->json();
        $this->owner->increment('credential_version');
        $this->renew($renewed)->assertBadRequest();
        $this->assertDatabaseCount('api_grants', 0);
    }

    public function test_per_user_binding_and_browser_revocation(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        $id = ApiGrant::sole()->id;
        $this->get('/oauth/agents/connections')->assertOk()->assertSee('My agent')->assertSee(self::RESOURCE);
        $owner = $this->owner;
        $this->owner = User::factory()->create(['user_role' => 'user']);
        $this->browser()->get($this->authorize())->assertForbidden();
        $this->post('/oauth/agents/connections/'.$id.'/revoke')->assertStatus(303);
        $tokens = $this->renew($tokens)->assertOk()->json();
        $this->owner = $owner;
        $this->browser()->post('/oauth/agents/connections/'.$id.'/revoke')->assertStatus(303);
        $this->renew($tokens)->assertBadRequest();
    }

    public function test_code_replay_and_absolute_expiry(): void
    {
        $code = $this->code();
        $tokens = $this->exchange($code)->assertOk()->json();
        $this->exchange($code)->assertBadRequest();
        $this->renew($tokens)->assertBadRequest();

        $tokens = $this->exchange($this->code())->assertOk()->json();
        for ($i = 0; $i < 4; $i++) {
            $this->travel(22)->days();
            $tokens = $this->renew($tokens)->assertOk()->json();
        }
        $this->travel(3)->days();
        $this->renew($tokens)->assertBadRequest();
    }
}
