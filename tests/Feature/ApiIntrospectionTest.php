<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Services\ApiAuthorization\ApiIntrospectionCredentials;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Testing\TestResponse;
use Tests\Concerns\IssuesAgentTokens;
use Tests\TestCase;

final class ApiIntrospectionTest extends TestCase
{
    use IssuesAgentTokens { setUp as agentSetUp; }
    use RefreshDatabase;

    private const OTHER_RESOURCE = 'https://billing.example.test/mcp';

    /** @var array<string, array{client_id: string, secret: string}> */
    private array $credentials = [];

    protected function setUp(): void
    {
        $this->agentSetUp();
        config(['auth-manager.api_catalog' => $this->agentCatalog(['billing' => $this->connectionApi('billing', self::OTHER_RESOURCE)])]);
        $entries = [];
        foreach (['records', 'billing'] as $api) {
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

    private function token(): array
    {
        return $this->exchange($this->code())->assertOk()->json();
    }

    public function test_an_active_token_is_described_to_its_own_api_only(): void
    {
        $this->getJson('/.well-known/oauth-authorization-server')
            ->assertJsonPath('introspection_endpoint', self::ISSUER.'/oauth/agents/introspect')
            ->assertJsonPath('introspection_endpoint_auth_methods_supported', ['client_secret_basic', 'client_secret_post']);
        $tokens = $this->token();

        $this->introspect($tokens['access_token'])->assertOk()->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson([
                'active' => true, 'iss' => self::ISSUER, 'sub' => 'OpaqueSubjectA', 'aud' => self::RESOURCE,
                'resource' => self::RESOURCE, 'client_id' => $this->client, 'scope' => 'mcp:use',
                'amr' => ['pwd'], 'acr' => 'single', 'credential_version' => (int) $this->owner->credential_version,
            ])->assertJsonMissingPath('grant_id')->assertJsonMissingPath('recovery_epoch');
        $this->introspect($tokens['access_token'], basic: false)->assertOk()->assertJsonPath('active', true);

        // Another API's credential learns nothing about this token.
        $this->introspect($tokens['access_token'], 'billing')->assertOk()->assertExactJson(['active' => false]);
        // A payload moved to another audience no longer matches its signature.
        [$header, $payload, $signature] = explode('.', $tokens['access_token']);
        $claims = json_decode(base64_decode(strtr($payload, '-_', '+/')), true);
        $forged = rtrim(strtr(base64_encode(json_encode(['aud' => self::OTHER_RESOURCE] + $claims)), '+/', '-_'), '=');
        $this->introspect($header.'.'.$forged.'.'.$signature, 'billing')->assertExactJson(['active' => false]);
        foreach ([$tokens['refresh_token'], 'not-a-token', $header.'.'.$forged.'.'.$signature] as $other) {
            $this->introspect($other)->assertOk()->assertExactJson(['active' => false]);
        }
        $this->travel(6)->minutes();
        $this->introspect($tokens['access_token'])->assertExactJson(['active' => false]);
    }

    public function test_ended_grants_changed_generations_and_changed_policy_are_inactive(): void
    {
        $tokens = $this->token();
        $renewed = $this->renew($tokens)->assertOk()->json();
        $this->introspect($tokens['access_token'])->assertJsonPath('active', true);
        $this->introspect($renewed['access_token'])->assertJsonPath('active', true);
        // Replaying a spent refresh token ends the grant and every token in it.
        $this->renew($tokens)->assertBadRequest();
        $this->introspect($renewed['access_token'])->assertExactJson(['active' => false]);

        $tokens = $this->token();
        config(['auth-manager.api_catalog.apis.records.name' => 'Records and files']);
        $this->introspect($tokens['access_token'])->assertExactJson(['active' => false]);
        config(['auth-manager.api_catalog' => $this->agentCatalog(['billing' => $this->connectionApi('billing', self::OTHER_RESOURCE)])]);

        $tokens = $this->token();
        $this->introspect($tokens['access_token'])->assertJsonPath('active', true);
        $this->browser()->post('/oauth/agents/connections/'.ApiGrant::where('access_hash', hash('sha256', $tokens['access_token']))->sole()->id.'/revoke')->assertStatus(303);
        $this->introspect($tokens['access_token'])->assertExactJson(['active' => false]);

        // The account's current state is read on every call, without asking the application.
        $tokens = $this->token();
        $this->owner->forceFill(['disabled_at' => now()])->save();
        $this->introspect($tokens['access_token'])->assertExactJson(['active' => false]);
        $this->owner->forceFill(['disabled_at' => null])->save();
        $this->introspect($tokens['access_token'])->assertJsonPath('active', true);
        $this->owner->increment('credential_version');
        $this->introspect($tokens['access_token'])->assertExactJson(['active' => false]);
    }

    public function test_credentials_are_checked_before_anything_is_answered(): void
    {
        $tokens = $this->token();
        $form = ['Content-Type' => 'application/x-www-form-urlencoded'];
        $records = $this->credentials['records'];

        $this->post('/oauth/agents/introspect', ['token' => $tokens['access_token']], $form + [
            'Authorization' => 'Basic '.base64_encode($records['client_id'].':wrong'),
        ])->assertUnauthorized()->assertExactJson(['error' => 'invalid_client'])->assertHeader('WWW-Authenticate', 'Basic realm="introspection"');
        $this->post('/oauth/agents/introspect', ['token' => $tokens['access_token'], 'client_id' => 'api-introspection-unknown', 'client_secret' => $records['secret']], $form)
            ->assertUnauthorized()->assertHeaderMissing('WWW-Authenticate');
        $this->post('/oauth/agents/introspect', ['token' => $tokens['access_token']], $form)->assertBadRequest();
        $this->post('/oauth/agents/introspect', ['token' => $tokens['access_token'], 'client_id' => $records['client_id'], 'client_secret' => $records['secret']], $form + [
            'Authorization' => 'Basic '.base64_encode($records['client_id'].':'.$records['secret']),
        ])->assertBadRequest();
        $this->postJson('/oauth/agents/introspect', ['token' => $tokens['access_token'], 'client_id' => $records['client_id'], 'client_secret' => $records['secret']])
            ->assertBadRequest();
        $this->introspect('')->assertBadRequest();

        for ($i = 0; $i < 28; $i++) {
            $this->post('/oauth/agents/introspect', ['token' => 'x', 'client_id' => $records['client_id'], 'client_secret' => 'wrong'], $form)->assertUnauthorized();
        }
        $this->introspect($tokens['access_token'])->assertStatus(429)->assertHeader('Retry-After');
    }

    public function test_a_disabled_api_is_unavailable_and_each_credential_has_a_budget(): void
    {
        $tokens = $this->token();
        config(['auth-manager.api_catalog.apis.records.enabled' => false]);
        $this->introspect($tokens['access_token'])->assertStatus(503)->assertHeader('Retry-After', '60');
        config(['auth-manager.api_catalog.apis.records.enabled' => true]);

        config(['auth-manager.api_introspection.per_minute' => 2]);
        $this->introspect($tokens['access_token'])->assertJsonPath('active', true);
        $this->introspect($tokens['access_token'])->assertJsonPath('active', true);
        $this->introspect($tokens['access_token'])->assertStatus(429)->assertHeader('Retry-After')->assertJsonPath('error', 'slow_down');
        $this->introspect($tokens['access_token'], 'billing')->assertOk()->assertExactJson(['active' => false]);
    }

    public function test_the_command_creates_a_credential_and_the_check_names_bad_entries(): void
    {
        $this->assertSame(1, Artisan::call('auth-manager:apis:introspection-credential', ['api' => 'unknown']));
        $this->assertSame(0, Artisan::call('auth-manager:apis:introspection-credential', ['api' => 'records']));
        $output = Artisan::output();
        preg_match('/^(\{.+\})$/m', $output, $entry);
        preg_match('/^client_id=(.+)$/m', $output, $id);
        preg_match('/^client_secret=(.+)$/m', $output, $secret);
        $loaded = ApiIntrospectionCredentials::load($entry[1]);
        $this->assertSame([], $loaded['errors']);
        $this->assertSame('records', $loaded['clients'][$id[1]]['api']);
        $this->assertSame(hash('sha256', $secret[1]), $loaded['clients'][$id[1]]['secret_sha256']);
        $this->assertStringNotContainsString($secret[1], $entry[1]);

        $this->assertSame(['Invalid API introspection credentials.'], ApiIntrospectionCredentials::load('[1]')['errors']);
        $this->assertSame(['Invalid API introspection credential entry.'], ApiIntrospectionCredentials::load(json_encode([
            'short' => ['api' => 'records', 'secret_sha256' => str_repeat('a', 64)],
        ]))['errors']);

        config(['auth-manager.api_introspection.credentials' => ApiIntrospectionCredentials::load(json_encode([
            'api-introspection-orphan' => ['api' => 'retired', 'secret_sha256' => str_repeat('a', 64)],
        ]))]);
        $this->assertSame(1, Artisan::call('auth-manager:apis:check'));
        $this->assertStringContainsString('retired: introspection credential for an API the catalog does not define', Artisan::output());
    }
}
