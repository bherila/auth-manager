<?php

namespace Tests\Feature;

use BWH\Auth\Models\PasskeyCredential;
use BWH\AuthManager\Models\EmergencyAccessDesignation;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class FederationScreensTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        config([
            'auth-manager.federation.enabled' => true,
            'auth-manager.federation.client_secrets' => ['partner' => 'synthetic-only-marker'],
            'auth-manager.federation.website_recovery' => false,
            'auth-manager.sign_in.code_only' => true,
        ]);
    }

    public function test_only_administrators_can_open_the_federation_screen(): void
    {
        $this->get('/admin/federation')->assertRedirect();
        $this->actingAs(User::factory()->create(['user_role' => 'user']))->get('/admin/federation')->assertForbidden();
        $this->get('/settings')->assertOk()->assertDontSee('data-nav="federation"', false);
    }

    public function test_a9_a11_the_read_only_page_includes_locked_limits_and_configuration_without_secret_values(): void
    {
        $provider = $this->provider();
        $provider->forceFill(['tested_at' => now()])->save();
        config(['auth-manager.federation.enabled' => false]);
        $page = $this->actingAs(User::factory()->create(['user_role' => 'admin']))->get('/admin/federation')->assertOk()
            ->assertSee('data-nav="federation" aria-current="page"', false)
            ->assertSee('read-only')->assertSee('Automatic linking')->assertSee('Off · Locked')
            ->assertSee('Partner Auth')->assertDontSee('synthetic-only-marker');
        $this->assertTrue($page->headers->hasCacheControlDirective('no-store'));
        $this->assertSame(1, preg_match('/id="federation-data">(.*?)<\/script>/s', (string) $page->getContent(), $matches));
        $data = json_decode($matches[1], true, flags: JSON_THROW_ON_ERROR);
        $this->assertFalse($data['deployment']['enabled']);
        $this->assertFalse($data['deployment']['automatic_linking']);
        $this->assertFalse($data['deployment']['website_recovery']);
        $this->assertTrue($data['deployment']['code_only']);
        $this->assertSame(['partner'], $data['deployment']['secret_references']);
        $this->assertNotNull($data['providers'][0]['tested_at']);
        $this->assertNull($data['providers'][0]['disabled_at']);
        $this->assertSame($data, $this->getJson('/api/admin/federation')->assertOk()->json());
    }

    public function test_local_sign_in_and_passkey_readiness_are_visible_when_federation_is_enabled(): void
    {
        $person = User::factory()->create(['user_role' => 'user', 'email_verified_at' => null]);
        $this->actingAs($person)->get('/settings')->assertOk()->assertSee('unverified here')
            ->assertSee('Email code')->assertSee('No passkeys')->assertSee('Not linked to another sign-in')->assertSee('Change password');
        config(['auth-manager.federation.enabled' => false]);
        // Without federation the summary stays; only linked sign-in goes.
        $this->get('/settings')->assertOk()->assertSee('data-test="sign-in-readiness"', false)
            ->assertDontSee('data-test="linked-identities"', false)->assertDontSee('Not linked to another sign-in');
    }

    public function test_required_sign_in_shows_recovery_readiness_and_current_outage_methods_only(): void
    {
        $person = User::factory()->create(['user_role' => 'user', 'email' => 'member@partner.example.test', 'email_verified_at' => now()]);
        $provider = $this->provider();
        $rule = SignInRule::query()->create([
            'identity_provider_id' => $provider->id, 'enabled' => true, 'mode' => 'required',
            'upstream_prompt' => 'confirm', 'fallback_mode' => 'provider_disabled',
            'fallback_methods' => ['passkey', 'email_code'], 'refresh_window_days' => 7,
        ]);
        $rule->domains()->create(['domain' => 'partner.example.test', 'alias' => false]);
        LinkedIdentity::query()->forceCreate([
            'user_id' => $person->id, 'identity_provider_id' => $provider->id, 'issuer' => $provider->issuer,
            'upstream_subject' => 'UpstreamOne', 'linked_by' => 'admin', 'linked_at' => now(),
            'verification_source' => 'administrator', 'window_renewed_at' => now(),
        ]);

        $admin = User::factory()->create(['user_role' => 'admin', 'email' => 'admin@partner.example.test']);
        EmergencyAccessDesignation::query()->create(['user_id' => $admin->id, 'designated_at' => now()]);
        $this->actingAs($admin)->get('/settings')->assertOk()->assertSee('always signs in locally')
            ->assertSee('Change password')->assertDontSee('To link a provider');
        $this->getJson('/api/admin/users/'.$person->id)->assertOk()->assertJsonPath('user.requires_upstream', true);
        $this->getJson('/api/admin/users/'.$admin->id)->assertOk()->assertJsonPath('user.requires_upstream', false);

        $this->actingAs($person)->withSession([FederationPolicy::SESSION => [
            'method' => 'upstream', 'user' => $person->id, 'provider' => $provider->id,
        ]])->get('/settings')->assertOk()->assertSee('verified by this Auth Manager')
            ->assertSee('Approved by an administrator')->assertSee('Partner Auth is required')
            ->assertSee('Enroll a recovery passkey before an outage.')->assertSee('No local recovery method')
            ->assertDontSee('Change password')->assertDontSee('id="password-heading"', false);

        PasskeyCredential::query()->create(['user_id' => $person->id, 'credential_id' => 'synthetic', 'public_key' => 'synthetic', 'counter' => 0]);
        $this->get('/settings')->assertOk()->assertSee('Your passkey is ready for a declared outage.');
        $provider->forceFill(['enabled' => false, 'disabled_at' => now()])->save();
        $this->get('/settings')->assertOk()->assertSee('A recovery passkey is enrolled and available now.')
            ->assertDontSee('Email code recovery is available now.');
        config(['auth-manager.federation.website_recovery' => true]);
        $this->get('/settings')->assertOk()->assertSee('Email code recovery is available now.');
    }

    private function provider(): IdentityProvider
    {
        return IdentityProvider::query()->create([
            'key' => 'partner', 'display_name' => 'Partner Auth', 'type' => 'auth_manager',
            'issuer' => 'https://partner.example.test', 'client_id' => 'synthetic-partner',
            'client_secret_reference' => 'partner', 'enabled' => true, 'callback_issuer_policy' => 'required',
        ]);
    }
}
