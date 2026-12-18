<?php

namespace Tests\Embedded;

use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\ApiAuthorization\ApiCatalog;
use BWH\AuthManager\Services\ApiAuthorization\ApiSigningKeys;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Illuminate\Support\Str;

final class EmbeddedApiAgentTest extends EmbeddedTestCase
{
    protected array $environment = ['AUTH_MANAGER_API_AGENTS' => 'true'];

    public function test_host_sign_in_and_mcp_consent_are_independent_on_the_same_provider(): void
    {
        $issuer = self::HOST.'/auth';
        $resource = self::HOST.'/api/mcp';
        config(['auth-manager.api_catalog' => ApiCatalog::load($issuer, null, json_encode([
            'catalog_version' => 1, 'source' => ['kind' => 'operator'],
            'apis' => ['records' => [
                'application' => 'records', 'name' => 'Records', 'enabled' => true,
                'default_resource' => 'mcp',
                'resources' => ['mcp' => ['identifier' => $resource, 'scopes' => ['mcp:use'], 'requires' => ['mcp:use']]],
                'scopes' => ['mcp:use' => ['description' => 'Read file metadata', 'connection' => true]],
                'policy' => ['user_access' => 'granted', 'dynamic_registration' => true, 'first_party_consent_skip' => false],
                'fragment' => ['sha256' => str_repeat('b', 64)],
            ]],
        ]))]);
        $this->createSigningKeys();
        $password = Str::random(24);
        [$user, $client, $secret] = $this->grantedClient($password);
        app(EmbeddedContext::class)->run(function () use ($client): void {
            $keys = new ApiSigningKeys;
            $keys->activate($keys->generate(), true);
            RegisteredApplication::create(['key' => 'records', 'name' => 'Records', 'launch_url' => self::HOST.'/login', 'enabled' => true])->clients()->attach($client->id);
        });
        $login = $this->authorizeThroughBrowser($client, $password);
        $this->exchange($client, $secret, $login['code'], $login['verifier']);
        $this->getJson('/.well-known/oauth-authorization-server/auth')->assertOk()
            ->assertJsonPath('issuer', $issuer)->assertJsonPath('jwks_uri', $issuer.'/.well-known/jwks.json');
        $this->getJson('/.well-known/oauth-authorization-server')->assertExactJson(['issuer' => 'host']);
        $id = $this->postJson('/auth/oauth/agents/register', [
            'client_name' => 'Agent', 'redirect_uris' => ['http://127.0.0.1:3210/callback'],
        ])->assertCreated()->json('client_id');
        $verifier = Str::random(64);
        $uri = 'http://127.0.0.1:5555/callback';
        $consent = $this->freshRequest()->withCookie('auth_manager_session', $login['session'])
            ->get('/auth/oauth/agents/authorize?'.http_build_query([
                'client_id' => $id, 'response_type' => 'code', 'redirect_uri' => $uri,
                'code_challenge_method' => 'S256', 'scope' => 'mcp:use', 'resource' => $resource,
                'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
            ]))->assertOk()->assertSee('Read file metadata');
        $approved = $this->freshRequest()->withCookie('auth_manager_session', $this->providerSession($consent))
            ->post('/auth/oauth/agents/authorize', ['decision' => 'approve', 'nonce' => $consent->viewData('nonce')])->assertStatus(303);
        parse_str(parse_url($approved->headers->get('Location'), PHP_URL_QUERY), $query);
        $token = $this->freshRequest()->post('/auth/oauth/agents/token', [
            'client_id' => $id, 'grant_type' => 'authorization_code', 'code' => $query['code'],
            'code_verifier' => $verifier, 'redirect_uri' => $uri, 'resource' => $resource,
        ], ['Content-Type' => 'application/x-www-form-urlencoded'])->assertOk()->json('access_token');
        $key = $this->getJson('/auth/.well-known/jwks.json')->assertOk()->json('keys.0');
        $claims = JWT::decode($token, JWK::parseKey($key));
        $this->assertSame($resource, $claims->aud);
        $this->assertSame($user->providerSubject(), $claims->sub);
        $this->getJson('/auth/api/oauth/user', ['Authorization' => 'Bearer '.$token])->assertUnauthorized();
    }
}
