<?php

namespace Tests\Concerns;

use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Support\Mount;
use Closure;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\ClientRepository;

/** C16 runs the same MCP browser and token requests against both OAuth resource deployments. */
trait ExercisesFederatedMcp
{
    private const MCP_UPSTREAM = 'https://upstream.example.test/accounts';

    private const MCP_CALLBACK = 'https://client.example.test/mcp/callback';

    public function test_c16_nested_mcp_authorization_consent_denial_step_up_refresh_and_revocation(): void
    {
        $this->withoutVite();
        config([
            'auth-manager.federation.enabled' => true,
            'auth-manager.federation.allowed_issuers' => [self::MCP_UPSTREAM],
            'auth-manager.federation.client_secrets' => ['upstream' => 'synthetic-upstream-secret'],
        ]);
        $issuer = config('auth-manager.issuer');
        $resource = config('auth-manager.resource');
        [$person, $client, $secret] = $this->inProvider(function (): array {
            $person = User::factory()->create(['email' => 'person@example.test', 'user_role' => 'user']);
            $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('MCP Client', [self::MCP_CALLBACK]);
            app(OAuthClientGrantService::class)->grant((string) $person->getKey(), (string) $client->getKey());
            $provider = IdentityProvider::query()->forceCreate([
                'key' => 'example', 'display_name' => 'Example', 'type' => 'auth_manager', 'issuer' => self::MCP_UPSTREAM,
                'client_id' => 'upstream-client', 'client_secret_reference' => 'upstream', 'enabled' => true,
                'callback_issuer_policy' => 'required',
            ]);
            $rule = SignInRule::query()->forceCreate([
                'identity_provider_id' => $provider->id, 'enabled' => true, 'mode' => 'required', 'upstream_prompt' => 'redirect',
                'fallback_mode' => 'never', 'refresh_window_days' => 7,
            ]);
            DB::table('sign_in_rule_domains')->insert(['sign_in_rule_id' => $rule->id, 'domain' => 'example.test', 'alias' => false]);
            LinkedIdentity::query()->forceCreate([
                'user_id' => $person->id, 'identity_provider_id' => $provider->id, 'issuer' => self::MCP_UPSTREAM,
                'upstream_subject' => 'UpstreamPerson', 'linked_by' => 'admin', 'linked_at' => now(), 'verification_source' => 'administrator',
            ]);

            return [$person, $client, (string) $client->plain_secret];
        });
        Http::preventStrayRequests();
        Http::fake([
            self::MCP_UPSTREAM.'/oauth/token' => Http::response(['token_type' => 'Bearer', 'access_token' => 'remote-marker', 'expires_in' => 300]),
            self::MCP_UPSTREAM.'/api/oauth/user' => Http::response([
                'sub' => 'UpstreamPerson', 'name' => 'Example', 'email' => 'remote@example.test', 'auth_time' => now()->timestamp,
            ]),
        ]);

        $verifier = str_repeat('m', 64);
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
        $parameters = [
            'client_id' => (string) $client->getKey(), 'code_challenge' => $challenge, 'code_challenge_method' => 'S256',
            'prompt' => 'consent', 'redirect_uri' => self::MCP_CALLBACK, 'resource' => $resource,
            'response_type' => 'code', 'scope' => 'mcp:use', 'state' => 'first-state',
        ];
        $authorize = Mount::path('/oauth/authorize');
        $outer = $authorize.'?'.http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
        $guest = $this->get($outer)->assertRedirect(url(Mount::path('/login')));
        $start = $this->mcpBrowser($guest)->post(Mount::path('/login/continue'), ['email' => $person->email])->assertRedirect();
        $returned = $this->mcpCallback($start, $challenge, false)->assertRedirect(url($outer));
        $consent = $this->mcpBrowser($returned)->get($outer)->assertOk()->assertSee('MCP Client')->assertSee('Use the protected MCP service');
        $denied = $this->mcpBrowser($consent)->delete($authorize, ['auth_token' => $this->mcpApprovalToken($consent)])->assertRedirect();
        $denial = $this->mcpRedirect($denied, self::MCP_CALLBACK);
        $this->assertSame('access_denied', $denial['error']);
        $this->assertSame('first-state', $denial['state']);
        $this->assertSame($issuer, $denial['iss']);

        // Single-factor federation must not upgrade the local assurance to a verified passkey.
        $strong = $authorize.'?'.http_build_query([
            ...$parameters, 'acr_values' => AuthenticationRequirement::ACR_PHISHING_RESISTANT, 'state' => 'strong',
        ]);
        $refused = $this->mcpBrowser($denied)->get($strong)->assertRedirect();
        $error = $this->mcpRedirect($refused, self::MCP_CALLBACK);
        $this->assertSame('unmet_authentication_requirements', $error['error']);
        $this->assertSame('strong', $error['state']);
        $this->assertSame($issuer, $error['iss']);

        $parameters['prompt'] = 'login consent';
        $parameters['max_age'] = '0';
        $parameters['acr_values'] = AuthenticationRequirement::ACR_SINGLE;
        ksort($parameters);
        $parameters['state'] = 'second-state';
        $stepUp = $authorize.'?'.http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
        $start = $this->mcpBrowser($refused)->get($stepUp)->assertRedirect();
        $returned = $this->mcpCallback($start, $challenge, true)->assertRedirect(url($stepUp));
        $consent = $this->mcpBrowser($returned)->get($stepUp)->assertOk()->assertSee('MCP Client');
        $approved = $this->mcpBrowser($consent)->post($authorize, ['auth_token' => $this->mcpApprovalToken($consent)])->assertRedirect();
        $approval = $this->mcpRedirect($approved, self::MCP_CALLBACK);
        $this->assertSame('second-state', $approval['state']);
        $this->assertSame($issuer, $approval['iss']);

        $token = Mount::path('/oauth/token');
        $base = ['client_id' => (string) $client->getKey(), 'client_secret' => $secret, 'resource' => $resource];
        $issued = $this->mcpBrowser()->post($token, [
            ...$base, 'grant_type' => 'authorization_code', 'code' => $approval['code'], 'code_verifier' => $verifier,
            'redirect_uri' => self::MCP_CALLBACK,
        ])->assertOk();
        $refreshed = $this->mcpBrowser()->post($token, [
            ...$base, 'grant_type' => 'refresh_token', 'refresh_token' => $issued->json('refresh_token'),
        ])->assertOk();
        foreach ([$issued, $refreshed] as $response) {
            $claims = OAuthResourceIndicator::tokenClaims((string) $response->json('access_token'));
            $this->assertSame($resource, $claims['resource']);
            $this->assertSame(['mcp:use'], $claims['scopes']);
            $this->assertSame((string) $person->getKey(), $claims['sub']);
            $this->assertStringNotContainsString('remote-marker', $response->getContent());
        }

        $this->inProvider(fn () => app(OAuthClientGrantService::class)->revoke((string) $person->getKey(), (string) $client->getKey()));
        $this->mcpBrowser()->post($token, [
            ...$base, 'grant_type' => 'refresh_token', 'refresh_token' => $refreshed->json('refresh_token'),
        ])->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
    }

    private function inProvider(Closure $callback): mixed
    {
        return Mount::embedded() ? app(EmbeddedContext::class)->run($callback) : $callback();
    }

    /** Standalone tests use Laravel's in-memory session across browser requests. */
    private function mcpBrowser(?TestResponse $previous = null): static
    {
        return $this;
    }

    private function mcpCallback(TestResponse $start, string $challenge, bool $stepUp): TestResponse
    {
        $inner = $this->mcpRedirect($start, self::MCP_UPSTREAM.'/oauth/authorize');
        $this->assertSame(url(Mount::path('/login/federation/example/callback')), $inner['redirect_uri']);
        $this->assertNotSame($challenge, $inner['code_challenge']);
        $this->assertArrayNotHasKey('resource', $inner);
        $this->assertSame('identity:read', $inner['scope']);
        $this->assertSame($stepUp ? 'login' : null, $inner['prompt'] ?? null);

        return $this->mcpBrowser($start)->get($inner['redirect_uri'].'?'.http_build_query([
            'iss' => self::MCP_UPSTREAM, 'state' => $inner['state'], 'code' => 'remote-code',
        ]));
    }

    /** @return array<string, string> */
    private function mcpRedirect(TestResponse $response, string $base): array
    {
        $location = (string) $response->headers->get('Location');
        $this->assertStringStartsWith($base.'?', $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);

        return $query;
    }

    private function mcpApprovalToken(TestResponse $page): string
    {
        $this->assertSame(1, preg_match('/name="auth_token" value="([^"]+)"/', $page->getContent(), $matches));

        return $matches[1];
    }
}
