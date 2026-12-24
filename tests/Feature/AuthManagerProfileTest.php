<?php

namespace Tests\Feature;

use BWH\Auth\Http\Middleware\EnforceOAuthPkce;
use BWH\Auth\Http\Middleware\EnforceOAuthResourceIndicator;
use BWH\AuthManager\Support\AuthManagerProfile;
use Illuminate\Support\Facades\Route;
use Tests\TestCase;

class AuthManagerProfileTest extends TestCase
{
    public function test_identity_is_the_default_profile_and_preserves_legacy_oauth_routes(): void
    {
        $this->assertSame('identity', config('auth-manager.profile'));
        $this->assertFalse(config('auth-manager.oauth_server'));
        $this->assertTrue(config('bherila-auth.routes.enabled'));
        $this->assertFalse(config('bherila-auth.oauth_server.enabled'));
        $this->assertSame(['identity:read'], array_keys(config('auth-manager.scopes')));
        $this->assertSame([], config('auth-manager.resource_required_scopes'));
        $this->assertNull(Route::getRoutes()->getByName('oauth.metadata.authorization-server'));
        $this->assertNull(Route::getRoutes()->getByName('oauth.register'));
        $this->assertNull(Route::getRoutes()->getByName('oauth.introspect'));

        foreach (['passport.authorizations.authorize', 'passport.authorizations.approve', 'passport.authorizations.deny', 'passport.token'] as $name) {
            $route = Route::getRoutes()->getByName($name);
            $this->assertNotNull($route);
            $this->assertNotContains(EnforceOAuthPkce::class, $route->gatherMiddleware());
            $this->assertNotContains(EnforceOAuthResourceIndicator::class, $route->gatherMiddleware());
        }
    }

    public function test_profiles_share_the_identity_scope_but_not_resource_policy(): void
    {
        $this->assertSame(['identity:read'], array_keys(AuthManagerProfile::Identity->scopes()));
        $this->assertSame([], AuthManagerProfile::Identity->resourceRequiredScopes());
        $this->assertSame(
            ['identity:read', 'mcp:use', 'offers:read'],
            array_keys(AuthManagerProfile::ResourceServer->scopes()),
        );
        $this->assertSame(['mcp:use', 'offers:read'], AuthManagerProfile::ResourceServer->resourceRequiredScopes());

        // The point of sharing the scope is browser sign-in, which sends no RFC 8707
        // resource parameter. Binding it to a resource would reintroduce invalid_target.
        $this->assertNotContains('identity:read', AuthManagerProfile::ResourceServer->resourceRequiredScopes());
        $this->assertNull(AuthManagerProfile::ResourceServer->defaultIssuer());
        $this->assertNull(AuthManagerProfile::ResourceServer->defaultResource());
    }

    public function test_legacy_bherila_name_is_an_alias_of_the_identity_profile(): void
    {
        $this->assertSame(AuthManagerProfile::Identity, AuthManagerProfile::fromName('bherila'));
        $this->assertSame(AuthManagerProfile::Identity, AuthManagerProfile::fromName('identity'));
        $this->assertSame(AuthManagerProfile::ResourceServer, AuthManagerProfile::fromName('resource'));
        $this->assertNull(AuthManagerProfile::fromName('Bherila'));
        $this->assertNull(AuthManagerProfile::fromName(null));

        try {
            foreach (['bherila' => AuthManagerProfile::Identity, 'identity' => AuthManagerProfile::Identity, 'resource' => AuthManagerProfile::ResourceServer] as $name => $expected) {
                $_ENV['AUTH_MANAGER_PROFILE'] = $_SERVER['AUTH_MANAGER_PROFILE'] = $name;
                $this->assertSame($expected, AuthManagerProfile::fromEnvironment(), $name);
            }

            $_ENV['AUTH_MANAGER_PROFILE'] = $_SERVER['AUTH_MANAGER_PROFILE'] = 'unknown';
            $this->expectException(\InvalidArgumentException::class);
            AuthManagerProfile::fromEnvironment();
        } finally {
            unset($_ENV['AUTH_MANAGER_PROFILE'], $_SERVER['AUTH_MANAGER_PROFILE']);
        }
    }

    public function test_theme_configuration_is_safe_for_embedding(): void
    {
        $this->assertSame('.bherila.net', config('auth-manager.theme.cookie_domain'));
        $this->assertSame(['bherila.net'], config('auth-manager.theme.allowed_hosts'));
        $this->assertNull(config('session.domain'));

        $rendered = view('layouts.theme-init')->render();
        $this->assertStringContainsString('var cookieDomain = ".bherila.net"', $rendered);
        $this->assertStringContainsString('var allowedHosts = ["bherila.net"]', $rendered);
        $this->assertStringNotContainsString('domain=.bherila.net', $rendered);
    }

    public function test_pages_ask_browsers_and_extensions_not_to_recolor_them(): void
    {
        $head = strstr((string) $this->get('/login')->assertOk()->getContent(), '</head>', true);

        $this->assertIsString($head);
        $this->assertSame(1, substr_count($head, '<meta name="color-scheme" content="light dark">'));
        $this->assertSame(1, substr_count($head, '<meta name="darkreader-lock">'));
        $this->assertLessThan(strpos($head, 'stylesheet') ?: PHP_INT_MAX, strpos($head, 'darkreader-lock'));
    }

    public function test_oauth_urls_reject_each_forbidden_component_independently(): void
    {
        foreach ([
            'https://identity.example.test?tenant=one',
            'https://identity.example.test#fragment',
            'https://user@identity.example.test',
            'https://user:password@identity.example.test',
        ] as $url) {
            try {
                AuthManagerProfile::validatedAbsoluteUrl($url, 'AUTH_MANAGER_OAUTH_ISSUER');
                $this->fail("Expected {$url} to be rejected.");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function test_oauth_urls_validate_hosts_and_preserve_local_loopback_support(): void
    {
        foreach ([
            'https://bad host',
            'https://bad_host.example.test',
            'https://-bad.example.test',
            'https://example..test',
            'https://::1',
            'https://identity.example.test:0',
        ] as $url) {
            try {
                AuthManagerProfile::validatedAbsoluteUrl($url, 'AUTH_MANAGER_OAUTH_RESOURCE');
                $this->fail("Expected {$url} to be rejected.");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        foreach ([
            'https://identity.example.test',
            'https://localhost',
            'https://127.0.0.1',
            'https://[::1]',
            'http://localhost',
            'http://127.0.0.1',
            'http://[::1]',
        ] as $url) {
            $this->assertSame($url, AuthManagerProfile::validatedAbsoluteUrl($url, 'AUTH_MANAGER_OAUTH_RESOURCE'));
        }
    }

    public function test_issuer_must_be_root_only_so_its_metadata_route_is_consistent(): void
    {
        $this->assertSame(
            'https://identity.example.test',
            AuthManagerProfile::validatedIssuerUrl('https://identity.example.test/', 'AUTH_MANAGER_OAUTH_ISSUER'),
        );

        foreach ([
            'https://identity.example.test/tenant',
            'https://identity.example.test/tenant/',
        ] as $issuer) {
            try {
                AuthManagerProfile::validatedIssuerUrl($issuer, 'AUTH_MANAGER_OAUTH_ISSUER');
                $this->fail("Expected {$issuer} to be rejected.");
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
