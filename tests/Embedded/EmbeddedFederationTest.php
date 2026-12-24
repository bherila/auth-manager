<?php

namespace Tests\Embedded;

use BWH\Auth\Models\TwoFactorAttempt;
use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Federation\FederationLimits;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use Tests\Feature\RequiresFederatedSignIn;

/**
 * Federation deployment limits under an embedded mount (docs/federation.md, docs/embedded-mode.md):
 * issue #228 A10 and G43. Embedded, upstream issuers come only from the deployment allowlist.
 */
final class EmbeddedFederationTest extends EmbeddedTestCase
{
    use RequiresFederatedSignIn;

    public function test_a10_embedded_an_empty_allowlist_permits_no_issuer_and_a_set_one_only_its_entries(): void
    {
        config(['auth-manager.federation.enabled' => true, 'auth-manager.federation.allowed_issuers' => []]);
        $limits = app(FederationLimits::class);
        $this->assertTrue($limits->allowlistRequired());
        $this->assertNotNull($limits->issuerRefusal('https://family-id.example.test'));

        config(['auth-manager.federation.allowed_issuers' => ['https://family-id.example.test']]);
        $this->assertNull($limits->issuerRefusal('https://family-id.example.test'));
        $this->assertNotNull($limits->issuerRefusal('https://other-id.example.test'));
        $this->assertTrue($limits->payload()['issuer_allowlist_required']);
    }

    public function test_a17_embedded_the_mounted_issuer_is_never_an_upstream_even_when_allowlisted(): void
    {
        $limits = app(FederationLimits::class);
        $this->assertSame(self::HOST.'/auth', $limits->localIssuer());
        config(['auth-manager.federation.allowed_issuers' => [self::HOST.'/auth']]);
        $this->assertNotNull($limits->issuerRefusal(self::HOST.'/auth'));
    }

    public function test_an_embedded_instance_connects_under_its_mount(): void
    {
        config(['auth-manager.federation.enabled' => true, 'auth-manager.federation.allowed_issuers' => ['https://family-id.example.test']]);
        $this->getJson(self::HOST.'/auth/api/federation/instance')->assertOk()->assertJsonPath('issuer', self::HOST.'/auth');
        $this->assertStringStartsWith(self::HOST.'/auth/login/federation/', FederatedSignIn::callbackTemplate());
        $this->postJson(self::HOST.'/auth/api/federation/connections', [
            'issuer' => 'https://partner.example.test/auth', 'name' => 'Example App', 'redirect_uri' => 'https://partner.example.test/auth/login/federation/family/callback',
        ])->assertCreated()->assertJsonStructure(['device_code', 'user_code', 'expires_in', 'interval']);
    }

    public function test_the_federation_tables_carry_the_provider_prefix(): void
    {
        app(EmbeddedContext::class)->run(function (): void {
            foreach (['identity_providers', 'sign_in_rules', 'sign_in_rule_domains', 'linked_identities', 'emergency_access_designations'] as $table) {
                $this->assertTrue(Schema::hasTable($table), $table);
            }
        });
        $this->assertFalse(Schema::connection('host')->hasTable('linked_identities'));
    }

    public function test_an_embedded_outage_code_signs_in_only_while_the_provider_is_disabled(): void
    {
        Mail::fake();
        config(['auth-manager.federation.allowed_issuers' => ['https://family.example.test']]);
        $this->inProvider(function (): void {
            $person = User::factory()->create(['email' => 'member@staff.example.test', 'password' => 'synthetic-password']);
            [, , $link] = $this->requireFederation($person);
            $link->forceFill(['window_renewed_at' => now()->subDay()])->save();
        });
        $credentials = ['email' => 'member@staff.example.test', 'password' => 'synthetic-password'];
        $attempts = fn (): int => $this->inProvider(static fn (): int => TwoFactorAttempt::query()->count());

        $this->freshRequest()->post('/auth/login', $credentials);
        $this->assertGuest('auth-manager');
        $this->freshRequest()->postJson('/auth/login/email-code', ['email' => $credentials['email']]);
        $this->assertSame(0, $attempts());

        $this->inProvider(static fn () => IdentityProvider::query()->sole()->forceFill(['enabled' => false, 'disabled_at' => now(), 'revision' => 2])->save());
        $sent = $this->freshRequest()->postJson('/auth/login/email-code', ['email' => $credentials['email']])->assertOk();
        $attempt = $this->inProvider(static fn (): TwoFactorAttempt => TwoFactorAttempt::query()->sole());
        $signedIn = $this->continuing($sent)->postJson('/auth/api/auth/two-factor/verify', ['attempt_token' => $attempt->token, 'code' => $attempt->code])->assertOk();
        $settings = $this->continuing($signedIn)->get('/auth/settings')->assertOk();

        $this->inProvider(static fn () => IdentityProvider::query()->sole()->forceFill(['enabled' => true, 'reenabled_at' => now(), 'revision' => 3])->save());
        $this->continuing($settings)->get('/auth/settings')->assertRedirect('/auth/login');
    }

    private function inProvider(callable $callback): mixed
    {
        return app(EmbeddedContext::class)->run($callback);
    }

    /** The next request of the same browser. JSON test calls carry cookies only with credentials. */
    private function continuing(TestResponse $previous): static
    {
        $session = $this->providerSession($previous);

        return $this->freshRequest()->withCredentials()->withCookie('auth_manager_session', $session);
    }
}
