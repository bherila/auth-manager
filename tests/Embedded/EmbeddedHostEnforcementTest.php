<?php

namespace Tests\Embedded;

use BWH\Auth\OAuth\Session\ProviderIdentityEnforcement;
use BWH\AuthManager\Embedded\EmbeddedConfig;
use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Support\Mount;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Provider identity enforcement belongs to the host as a relying party. The embedded provider
 * reads the host's environment, and enforcement on there made its authorization server demand
 * a relying-party binding from the provider's own people, so every authorization failed.
 */
final class EmbeddedHostEnforcementTest extends EmbeddedTestCase
{
    protected array $environment = ['BHERILA_AUTH_PROVIDER_IDENTITY_ENABLED' => 'true'];

    private const PASSWORD = 'correct horse battery staple';

    protected function setUp(): void
    {
        parent::setUp();
        // The host recorded its cutover, in its own database.
        (require EmbeddedConfig::authLaravelPath('database/migrations/2026_11_18_000000_create_provider_identity_cutover_table.php'))->up();
        $this->assertTrue(Schema::hasTable(ProviderIdentityEnforcement::TABLE));
        DB::table(ProviderIdentityEnforcement::TABLE)->insert(['id' => 1, 'provider' => 'example', 'recorded_at' => now(), 'created_at' => now(), 'updated_at' => now()]);
    }

    public function test_the_provider_authorizes_and_issues_tokens_while_the_host_enforces(): void
    {
        config(['bherila-auth.provider_identity.bearer_guard' => 'host-api']);
        [, $client, $secret] = $this->grantedClient(self::PASSWORD);
        // The host's answer, cached for the process, as its middleware would leave it.
        $this->assertTrue(app(ProviderIdentityEnforcement::class)->enabled());
        $this->assertSame(Mount::EMBEDDED_API_GUARD, app(EmbeddedContext::class)->run(
            fn () => config('bherila-auth.provider_identity.bearer_guard'),
        ));

        $authorization = $this->authorizeThroughBrowser($client, self::PASSWORD);
        $tokens = $this->exchange($client, $secret, $authorization['code'], $authorization['verifier']);

        $this->assertIsString($tokens['access_token'] ?? null);
        $this->assertSame('host-api', config('bherila-auth.provider_identity.bearer_guard'));
        $this->assertTrue(app(ProviderIdentityEnforcement::class)->enabled(), 'The host still enforces.');
    }

    public function test_the_provider_context_never_sees_the_hosts_enforcement(): void
    {
        $host = app(ProviderIdentityEnforcement::class);
        $this->assertTrue($host->configured());
        $this->assertTrue($host->cutOver());

        [$enabled, $same] = app(EmbeddedContext::class)->run(fn (): array => [
            app(ProviderIdentityEnforcement::class)->enabled(),
            app(ProviderIdentityEnforcement::class) === $host,
        ]);

        $this->assertFalse($enabled);
        $this->assertFalse($same, 'The host instance caches the host cutover; the provider gets its own.');
        $this->assertSame($host, app(ProviderIdentityEnforcement::class), 'Leaving the context restores the host instance.');
        $this->assertTrue(app(ProviderIdentityEnforcement::class)->enabled());
    }
}
