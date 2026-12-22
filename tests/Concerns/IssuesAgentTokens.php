<?php

namespace Tests\Concerns;

use BWH\Auth\OAuth\Api\ApiCatalogFragment;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\ApiCatalog;
use BWH\AuthManager\Services\ApiAuthorization\ApiIntrospectionCredentials;
use BWH\AuthManager\Services\ApiAuthorization\ApiSigningKeys;
use BWH\AuthManager\Services\AuthenticationContext;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Passport;

/** A connection-only API with one registered agent, signed in as its owner. */
trait IssuesAgentTokens
{
    /** @var array<string, array{client_id: string, secret: string}> */
    private array $credentials = [];

    /** @param  list<string>  $apis */
    private function introspectionCredentials(array $apis): void
    {
        $entries = [];
        foreach ($apis as $api) {
            $credential = ApiIntrospectionCredentials::generate($api);
            $this->credentials[$api] = $credential;
            $entries += $credential['entry'];
        }
        config(['auth-manager.api_introspection.credentials' => ApiIntrospectionCredentials::load(json_encode($entries))]);
    }

    private function introspect(string $token, string $api = 'records', bool $basic = true): TestResponse
    {
        $credential = $this->credentials[$api];
        $body = ['token' => $token, 'token_type_hint' => 'access_token'];
        $headers = ['Content-Type' => 'application/x-www-form-urlencoded'];
        if ($basic) {
            $headers['Authorization'] = 'Basic '.base64_encode(urlencode($credential['client_id']).':'.urlencode($credential['secret']));
        } else {
            $body += ['client_id' => $credential['client_id'], 'client_secret' => $credential['secret']];
        }

        return $this->post('/oauth/agents/introspect', $body, $headers);
    }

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
            'auth-manager.api_catalog' => $this->agentCatalog(),
        ]);
        RegisteredApplication::create(['key' => 'records', 'name' => 'Records', 'launch_url' => self::RESOURCE, 'enabled' => true]);
        $this->owner = User::factory()->make(['user_role' => 'user']);
        $this->owner->forceFill(['subject' => 'OpaqueSubjectA'])->save();
        $this->verifier = Str::random(64);
        $this->client = $this->register();
    }

    private function register(): string
    {
        return $this->postJson('/oauth/agents/register', [
            'client_name' => 'My agent', 'redirect_uris' => [self::CALLBACK],
        ])->assertCreated()->assertJsonPath('token_endpoint_auth_method', 'none')->json('client_id');
    }

    /** @param  array<string, array<string, mixed>>  $more */
    private function agentCatalog(array $more = []): array
    {
        return ApiCatalog::load(self::ISSUER, null, json_encode([
            'catalog_version' => 1, 'source' => ['kind' => 'operator'],
            'apis' => ['records' => $this->connectionApi('records', self::RESOURCE), ...$more],
        ]));
    }

    /** @return array<string, mixed> */
    private function connectionApi(string $application, string $resource): array
    {
        $api = [
            'application' => $application, 'name' => ucfirst($application), 'enabled' => true,
            'default_resource' => 'mcp',
            'resources' => ['mcp' => ['identifier' => $resource, 'scopes' => ['mcp:use'], 'requires' => ['mcp:use']]],
            'scopes' => ['mcp:use' => ['description' => 'Read file metadata', 'connection' => true]],
            'policy' => ['user_access' => 'open', 'dynamic_registration' => true, 'first_party_consent_skip' => false],
        ];

        return [...$api, 'fragment' => ['sha256' => ApiCatalogFragment::digest($api)]];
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

    /** A code, through the consent screen unless an earlier consent covers the request. */
    private function code(array $changes = []): string
    {
        $response = $this->browser()->get($this->authorize($changes));
        if ($response->status() === 200) {
            $response->assertSee('My agent')->assertSee(self::CALLBACK, false);
            $response = $this->post('/oauth/agents/authorize', ['nonce' => $response->viewData('nonce'), 'decision' => 'approve']);
        }
        $response->assertStatus(303);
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
}
