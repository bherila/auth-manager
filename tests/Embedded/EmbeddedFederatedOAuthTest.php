<?php

namespace Tests\Embedded;

use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Testing\TestResponse;

final class EmbeddedFederatedOAuthTest extends EmbeddedTestCase
{
    private const UPSTREAM = 'https://accounts.example.test/upstream';

    protected array $environment = ['AUTH_MANAGER_IDENTITY_RESPONSE_ISSUER' => 'true'];

    public function test_the_identity_profile_publishes_its_own_issuer_at_the_exact_mount_paths(): void
    {
        foreach (['/.well-known/oauth-authorization-server/auth', '/auth/.well-known/oauth-authorization-server'] as $path) {
            $this->getJson($path)->assertOk()
                ->assertJsonPath('issuer', self::HOST.'/auth')
                ->assertJsonPath('authorization_response_iss_parameter_supported', true)
                ->assertJsonPath('authorization_endpoint', self::HOST.'/auth/oauth/authorize')
                ->assertJsonPath('token_endpoint', self::HOST.'/auth/oauth/token')
                ->assertJsonMissingPath('registration_endpoint')
                ->assertJsonPath('scopes_supported', ['identity:read']);
        }
        $this->getJson('/.well-known/oauth-authorization-server')->assertExactJson(['issuer' => 'host']);
        $this->assertFalse(config('auth-manager.oauth_server'));
        $this->assertFalse(app(EmbeddedContext::class)->run(fn () => config('bherila-auth.oauth_server.enabled')));
    }

    public function test_a27_a28_preferred_upstream_sign_in_returns_only_the_local_identity_and_issuer(): void
    {
        [$user, $client, $secret] = $this->grantedClient('local-password');
        config([
            'auth-manager.federation.enabled' => true,
            'auth-manager.federation.allowed_issuers' => [self::UPSTREAM],
            'auth-manager.federation.client_secrets' => ['upstream' => 'synthetic-secret'],
        ]);
        app(EmbeddedContext::class)->run(function () use ($user): void {
            $provider = IdentityProvider::query()->forceCreate([
                'key' => 'upstream', 'display_name' => 'Example', 'type' => 'auth_manager', 'issuer' => self::UPSTREAM,
                'client_id' => 'upstream-client', 'client_secret_reference' => 'upstream', 'enabled' => true,
                'callback_issuer_policy' => 'advertised',
            ]);
            $rule = SignInRule::query()->forceCreate([
                'identity_provider_id' => $provider->id, 'enabled' => true, 'mode' => 'preferred', 'upstream_prompt' => 'redirect',
                'fallback_mode' => 'never', 'refresh_window_days' => 7,
            ]);
            DB::table('sign_in_rule_domains')->insert(['sign_in_rule_id' => $rule->id, 'domain' => 'example.test', 'alias' => false]);
            LinkedIdentity::query()->forceCreate([
                'user_id' => $user->id, 'identity_provider_id' => $provider->id, 'issuer' => self::UPSTREAM,
                'upstream_subject' => 'RemotePerson42', 'linked_by' => 'admin', 'linked_at' => now(), 'verification_source' => 'administrator',
            ]);
        });
        Http::preventStrayRequests();
        Http::fake([
            'https://accounts.example.test/.well-known/oauth-authorization-server/upstream' => Http::response([
                'issuer' => self::UPSTREAM, 'authorization_response_iss_parameter_supported' => true,
            ]),
            self::UPSTREAM.'/oauth/token' => Http::response(['token_type' => 'Bearer', 'access_token' => 'remote-marker', 'expires_in' => 300]),
            self::UPSTREAM.'/api/oauth/user' => Http::response(['sub' => 'RemotePerson42', 'email' => 'remote@example.test', 'name' => 'Remote Person']),
        ]);

        $verifier = str_repeat('v', 64);
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
        $outer = '/auth/oauth/authorize?'.http_build_query([
            'client_id' => (string) $client->getKey(), 'code_challenge' => $challenge, 'code_challenge_method' => 'S256',
            'nonce' => 'outer-nonce', 'redirect_uri' => self::CALLBACK, 'response_type' => 'code', 'scope' => 'identity:read', 'state' => 'outer-state',
        ]);
        $guest = $this->freshRequest()->get($outer)->assertRedirect(self::HOST.'/auth/login');
        $start = $this->resume($guest)->post('/auth/login/continue', ['email' => 'person@example.test'])->assertRedirect();
        $upstream = (string) $start->headers->get('Location');
        $this->assertStringStartsWith(self::UPSTREAM.'/oauth/authorize?', $upstream);
        parse_str((string) parse_url($upstream, PHP_URL_QUERY), $inner);
        $this->assertSame(self::HOST.'/auth/login/federation/upstream/callback', $inner['redirect_uri']);
        $this->assertNotSame('outer-state', $inner['state']);
        $this->assertNotSame($challenge, $inner['code_challenge']);
        $this->assertArrayNotHasKey('nonce', $inner);

        $callback = $this->resume($start)->get($inner['redirect_uri'].'?'.http_build_query([
            'code' => 'remote-code', 'state' => $inner['state'], 'iss' => self::UPSTREAM,
        ]))->assertRedirect(self::HOST.$outer);
        $approved = $this->resume($callback)->get($outer)->assertRedirect();
        $location = (string) $approved->headers->get('Location');
        $this->assertStringStartsWith(self::CALLBACK.'?', $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $result);
        $this->assertSame(self::HOST.'/auth', $result['iss']);
        $this->assertSame('outer-state', $result['state']);
        $tokens = $this->exchange($client, $secret, $result['code'], $verifier);
        $identity = $this->freshRequest()->withToken($tokens['access_token'])->getJson('/auth/api/oauth/user')
            ->assertOk()->assertJsonPath('sub', (string) $user->getKey())->assertJsonPath('email', 'person@example.test')
            ->assertJsonPath('amr', ['fed']);
        foreach ([self::UPSTREAM, 'remote-code', 'remote-marker', 'RemotePerson42', $inner['state']] as $artifact) {
            $this->assertStringNotContainsString($artifact, rawurldecode($location).json_encode([$tokens, $identity->json()], JSON_UNESCAPED_SLASHES));
        }

        $consent = $this->resume($callback)->get($outer.'&prompt=consent')->assertOk();
        $this->assertSame(1, preg_match('/name="auth_token" value="([^"]+)"/', $consent->getContent(), $matches));
        $denied = $this->resume($consent)->delete('/auth/oauth/authorize', ['auth_token' => $matches[1]])->assertRedirect();
        parse_str((string) parse_url((string) $denied->headers->get('Location'), PHP_URL_QUERY), $error);
        $this->assertSame('access_denied', $error['error']);
        $this->assertSame(self::HOST.'/auth', $error['iss']);
        $this->assertSame('outer-state', $error['state']);
    }

    private function resume(TestResponse $previous): static
    {
        return $this->freshRequest()->withCookie('auth_manager_session', $this->providerSession($previous));
    }
}
