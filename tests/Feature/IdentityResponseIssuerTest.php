<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Laravel\Passport\ClientRepository;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Tests\TestCase;

#[RunTestsInSeparateProcesses]
#[PreserveGlobalState(false)]
final class IdentityResponseIssuerTest extends TestCase
{
    use RefreshDatabase;

    private const ISSUER = 'https://identity.example.test';

    protected function setUp(): void
    {
        $_ENV['AUTH_MANAGER_PROFILE'] = $_SERVER['AUTH_MANAGER_PROFILE'] = 'identity';
        $_ENV['AUTH_MANAGER_OAUTH_ISSUER'] = $_SERVER['AUTH_MANAGER_OAUTH_ISSUER'] = self::ISSUER;
        $_ENV['AUTH_MANAGER_IDENTITY_RESPONSE_ISSUER'] = $_SERVER['AUTH_MANAGER_IDENTITY_RESPONSE_ISSUER'] = 'true';
        parent::setUp();
        $this->withoutVite();
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $this->assertNotFalse($key);
        $this->assertTrue(openssl_pkey_export($key, $private));
        config(['passport.private_key' => $private, 'passport.public_key' => openssl_pkey_get_details($key)['key']]);
    }

    public function test_issuer_opt_in_is_consistent_on_discovery_approval_and_denial_and_keeps_resource_features_off(): void
    {
        $this->getJson('/.well-known/oauth-authorization-server')->assertOk()
            ->assertJsonPath('issuer', self::ISSUER)
            ->assertJsonPath('authorization_response_iss_parameter_supported', true)
            ->assertJsonPath('scopes_supported', ['identity:read'])
            ->assertJsonMissingPath('registration_endpoint');

        $callback = 'https://app.example.test/callback';
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Example Application', [$callback]);
        $person = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $person->getKey(), (string) $client->getKey());
        $this->actingAs($person);
        $authorize = '/oauth/authorize?'.http_build_query([
            'client_id' => $client->getKey(), 'redirect_uri' => $callback, 'response_type' => 'code', 'scope' => 'identity:read',
            'state' => 'state-value', 'prompt' => 'consent', 'code_challenge' => str_repeat('a', 43), 'code_challenge_method' => 'S256',
        ]);
        foreach (['POST' => 'code', 'DELETE' => 'error'] as $method => $field) {
            $this->get($authorize)->assertOk();
            $redirect = $this->call($method, '/oauth/authorize', ['auth_token' => session('authToken')])->assertRedirect();
            $location = (string) $redirect->headers->get('Location');
            $this->assertStringStartsWith($callback.'?', $location);
            parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
            $this->assertSame(self::ISSUER, $query['iss']);
            $this->assertSame(1, substr_count($location, 'iss='));
            $this->assertSame('state-value', $query['state']);
            $this->assertNotEmpty($query[$field]);
            $this->assertFalse(config('bherila-auth.oauth_server.enabled'));
        }
        $this->postJson('/oauth/register')->assertNotFound();
    }
}
