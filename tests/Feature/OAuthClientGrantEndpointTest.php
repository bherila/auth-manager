<?php

namespace Tests\Feature;

use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Passport;
use Tests\TestCase;

class OAuthClientGrantEndpointTest extends TestCase
{
    use RefreshDatabase;

    private string $keyDirectory;

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
        $this->keyDirectory = storage_path('framework/testing/oauth-'.Str::uuid());
        File::ensureDirectoryExists($this->keyDirectory, 0700);

        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $this->assertNotFalse($key);
        $this->assertTrue(openssl_pkey_export($key, $privateKey));
        $details = openssl_pkey_get_details($key);
        $this->assertIsArray($details);

        File::put($this->keyDirectory.'/oauth-private.key', $privateKey);
        File::put($this->keyDirectory.'/oauth-public.key', $details['key']);
        chmod($this->keyDirectory.'/oauth-private.key', 0600);
        chmod($this->keyDirectory.'/oauth-public.key', 0600);
        Passport::loadKeysFrom($this->keyDirectory);
    }

    protected function tearDown(): void
    {
        Passport::$keyPath = null;
        File::deleteDirectory($this->keyDirectory);

        parent::tearDown();
    }

    public function test_code_exchange_rechecks_a_grant_removed_after_authorization(): void
    {
        [$user, $client, $secret] = $this->grantedClient();
        $authorizationCode = $this->authorizationCode($user, $client);
        app(OAuthClientGrantService::class)->revoke((string) $user->getKey(), (string) $client->getKey());

        $this->post('/oauth/token', $this->authorizationCodePayload($client, $secret, $authorizationCode))
            ->assertStatus(400)
            ->assertJsonPath('error', 'invalid_grant');
    }

    public function test_a_provider_session_launches_a_registered_app_through_pkce_without_another_prompt(): void
    {
        $this->withoutVite();
        [$user, $client, $secret] = $this->grantedClient();
        $application = RegisteredApplication::create(['key' => 'example-app', 'name' => 'Example Application',
            'launch_url' => 'https://app.example.test/custom/sso/start', 'enabled' => true]);
        $application->clients()->attach($client);
        $this->actingAs($user)->get('/applications')->assertOk()
            ->assertSee('href="https://app.example.test/custom/sso/start"', false);

        // The relying app starts authorization with its own state and S256 challenge.
        $code = $this->authorizationCode($user, $client);
        $token = $this->post('/oauth/token', $this->authorizationCodePayload($client, $secret, $code))
            ->assertOk()->json('access_token');
        Auth::forgetGuards();
        $this->withToken($token)->getJson('/api/oauth/user')->assertOk()
            ->assertJsonPath('sub', $user->providerSubject());
    }

    public function test_provider_logout_requires_sign_in_before_the_next_application_authorization(): void
    {
        $this->withoutVite();
        config(['auth-manager.sign_in.code_after_password' => false]);
        [$user, $client] = $this->grantedClient();
        $this->authorizationCode($user, $client);
        $this->get('/oauth/end-session?'.http_build_query([
            'client_id' => (string) $client->getKey(),
            'post_logout_redirect_uri' => 'https://app.example.test/',
        ]))->assertRedirect('https://app.example.test/');
        $this->assertGuest();

        $authorization = $this->authorizationUrl($client);
        $this->get($authorization)->assertRedirect(route('auth-manager.login'));
        $this->post('/login', ['email' => $user->email, 'password' => 'password'])
            ->assertRedirect(url($authorization));
        $response = $this->get($authorization)->assertRedirect();
        $this->assertStringStartsWith('https://app.example.test/oauth/callback?', $response->headers->get('Location'));
        $this->assertAuthenticatedAs($user);
    }

    public function test_rotated_credentials_allow_a_fresh_bearer_without_a_browser_session(): void
    {
        [$user, $client, $secret] = $this->grantedClient();
        $user->forceFill(['credential_version' => 2])->save();
        $this->withSession([EnsureCredentialVersion::SESSION_KEY => 2]);
        $code = $this->authorizationCode($user, $client);
        $token = $this->post('/oauth/token', $this->authorizationCodePayload($client, $secret, $code))
            ->assertOk()->json('access_token');

        Auth::forgetGuards();
        $this->flushSession();
        $this->withToken($token)->getJson('/api/oauth/user')->assertOk()->assertJsonPath('credential_version', 2);

        $user->forceFill(['credential_version' => 3])->save();
        Auth::forgetGuards();
        $this->withToken($token)->getJson('/api/oauth/user')->assertUnauthorized();
    }

    public function test_code_exchange_rechecks_account_status_changed_after_authorization(): void
    {
        [$user, $client, $secret] = $this->grantedClient();
        $authorizationCode = $this->authorizationCode($user, $client);
        $user->update(['disabled_at' => now()]);

        $this->post('/oauth/token', $this->authorizationCodePayload($client, $secret, $authorizationCode))
            ->assertStatus(400)
            ->assertJsonPath('error', 'invalid_grant');
    }

    public function test_removing_a_grant_invalidates_access_and_refresh_immediately(): void
    {
        [$user, $client, $secret] = $this->grantedClient();
        $authorizationCode = $this->authorizationCode($user, $client);
        $tokenResponse = $this->post(
            '/oauth/token',
            $this->authorizationCodePayload($client, $secret, $authorizationCode),
        )->assertOk();
        $accessToken = (string) $tokenResponse->json('access_token');
        $refreshToken = (string) $tokenResponse->json('refresh_token');

        $this->withToken($accessToken)->getJson('/api/oauth/user')->assertOk()
            ->assertJsonPath('credential_version', (int) $user->credential_version);

        app(OAuthClientGrantService::class)->revoke((string) $user->getKey(), (string) $client->getKey());
        Auth::forgetGuards();

        $this->withToken($accessToken)->getJson('/api/oauth/user')->assertUnauthorized();
        $this->withoutHeader('Authorization');
        Auth::forgetGuards();
        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => (string) $client->getKey(),
            'client_secret' => $secret,
            'refresh_token' => $refreshToken,
        ])->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
    }

    public function test_disabled_account_cannot_use_existing_access_or_refresh_credentials(): void
    {
        [$user, $client, $secret] = $this->grantedClient();
        $authorizationCode = $this->authorizationCode($user, $client);
        $tokenResponse = $this->post(
            '/oauth/token',
            $this->authorizationCodePayload($client, $secret, $authorizationCode),
        )->assertOk();
        $accessToken = (string) $tokenResponse->json('access_token');
        $refreshToken = (string) $tokenResponse->json('refresh_token');
        $user->update(['disabled_at' => now()]);
        Auth::forgetGuards();

        $this->withToken($accessToken)->getJson('/api/oauth/user')->assertUnauthorized();
        $this->withoutHeader('Authorization');
        Auth::forgetGuards();
        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => (string) $client->getKey(),
            'client_secret' => $secret,
            'refresh_token' => $refreshToken,
        ])->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
    }

    public function test_deleting_a_client_invalidates_an_existing_bearer_token(): void
    {
        [$user, $client, $secret] = $this->grantedClient();
        $authorizationCode = $this->authorizationCode($user, $client);
        $accessToken = (string) $this->post(
            '/oauth/token',
            $this->authorizationCodePayload($client, $secret, $authorizationCode),
        )->assertOk()->json('access_token');

        DB::table('oauth_clients')->where('id', $client->getKey())->delete();
        Auth::forgetGuards();

        $this->withToken($accessToken)->getJson('/api/oauth/user')->assertUnauthorized();
    }

    /**
     * The decision on the consent page names no client of its own: it is checked against the
     * client of the authorization it answers, with federation on or off.
     */
    public function test_approving_or_denying_consent_rechecks_access_to_the_pending_client(): void
    {
        $this->withoutVite();
        foreach ([false, true] as $federation) {
            config(['auth-manager.federation.enabled' => $federation]);
            foreach (['POST', 'DELETE'] as $method) {
                [$user, $client] = $this->grantedClient();
                $this->actingAs($user)->get($this->authorizationUrl($client).'&prompt=consent')->assertOk();
                $token = session('authToken');
                app(OAuthClientGrantService::class)->revoke((string) $user->getKey(), (string) $client->getKey());

                $this->call($method, '/oauth/authorize', ['auth_token' => $token])
                    ->assertForbidden()->assertSee('Example Application');
            }
        }

        // With access intact the decision goes through as before.
        [$user, $client] = $this->grantedClient();
        $this->actingAs($user)->get($this->authorizationUrl($client).'&prompt=consent')->assertOk();
        $location = (string) $this->post('/oauth/authorize', ['auth_token' => session('authToken')])->assertRedirect()->headers->get('Location');
        $this->assertStringStartsWith('https://app.example.test/oauth/callback?', $location);
        $this->assertStringContainsString('code=', $location);
    }

    /** @return array{User, Client, string} */
    private function grantedClient(): array
    {
        $user = User::factory()->create(['user_role' => 'user']);
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient(
            'Example Application',
            ['https://app.example.test/oauth/callback'],
        );
        $secret = (string) $client->plain_secret;
        app(OAuthClientGrantService::class)->grant((string) $user->getKey(), (string) $client->getKey());

        return [$user, $client, $secret];
    }

    private function authorizationCode(User $user, Client $client): string
    {
        $verifier = str_repeat('v', 64);
        $response = $this->actingAs($user)->get($this->authorizationUrl($client))->assertRedirect();
        parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);
        $this->assertSame('state-value', $query['state'] ?? null);
        $this->assertIsString($query['code'] ?? null);

        session(['oauth-test-verifier' => $verifier]);

        return $query['code'];
    }

    private function authorizationUrl(Client $client): string
    {
        $verifier = str_repeat('v', 64);
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');

        $parameters = [
            'client_id' => (string) $client->getKey(),
            'redirect_uri' => 'https://app.example.test/oauth/callback',
            'response_type' => 'code',
            'scope' => 'identity:read',
            'state' => 'state-value',
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ];
        ksort($parameters);

        return '/oauth/authorize?'.http_build_query($parameters);
    }

    /** @return array<string, string> */
    private function authorizationCodePayload(Client $client, string $secret, string $code): array
    {
        return [
            'grant_type' => 'authorization_code',
            'client_id' => (string) $client->getKey(),
            'client_secret' => $secret,
            'redirect_uri' => 'https://app.example.test/oauth/callback',
            'code' => $code,
            'code_verifier' => (string) session('oauth-test-verifier'),
        ];
    }
}
