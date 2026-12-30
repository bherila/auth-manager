<?php

namespace Tests\Feature;

use BWH\Auth\Contracts\LocalCredentialPolicy;
use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\Auth\OAuth\Session\AuthenticationContext as SharedAuthenticationContext;
use BWH\Auth\Services\WebAuthnService;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\EmergencyAccessDesignation;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\Federation\FirstPasskey;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use BWH\AuthManager\Services\UserAccountStatusService;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Tests\TestCase;

class FederationPolicyTest extends TestCase
{
    use RefreshDatabase;
    use RequiresFederatedSignIn;

    private User $person;

    private IdentityProvider $provider;

    private SignInRule $rule;

    private LinkedIdentity $link;

    private FederationPolicy $policy;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Mail::fake();
        $this->person = User::factory()->create(['email' => 'member@staff.example.test', 'password' => 'synthetic-password', 'user_role' => 'user']);
        [$this->provider,$this->rule,$this->link] = $this->requireFederation($this->person);
        $this->policy = app(FederationPolicy::class);
    }

    private function admin(): User
    {
        $admin = User::factory()->create(['user_role' => 'admin', 'email' => 'recovery@staff.example.test', 'password' => 'synthetic-password']);
        EmergencyAccessDesignation::create(['user_id' => $admin->id, 'designated_by' => $admin->id, 'designated_at' => now()]);

        return $admin;
    }

    private function recent(User $admin): static
    {
        return $this->actingAs($admin)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $admin->credential_version,
            RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $admin->id, 'authenticated_at' => now()->timestamp],
        ]);
    }

    public function test_required_blocks_password_reset_and_code_but_the_emergency_account_remains_local(): void
    {
        $this->post('/login/continue', ['email' => $this->person->email])->assertRedirect('/login');
        $this->get('/login')->assertOk()->assertSee('Continue with Family')->assertDontSee('name="password"', false)
            ->assertDontSee('id="passkey-login-mount"', false)->assertDontSee('id="email-code-login-mount"', false);
        // A password for a required domain is never checked: the page answers with the routed step.
        $this->post('/login', ['email' => $this->person->email, 'password' => 'synthetic-password'])
            ->assertRedirect('/login')->assertSessionHasNoErrors();
        $this->get('/login')->assertOk()->assertSee('Continue with Family')->assertDontSee('name="password"', false);
        $this->assertGuest();
        // The emergency form's flag reaches the password check, which still refuses a required account.
        $this->post('/login', ['email' => $this->person->email, 'password' => 'synthetic-password', 'emergency' => 1])->assertSessionHasErrors('email');
        $this->assertGuest();
        $this->postJson('/login/email-code', ['email' => $this->person->email])->assertOk()->assertJsonPath('success', true);
        $this->assertSame(0, TwoFactorAttempt::count());
        $this->assertFalse(app(LocalCredentialPolicy::class)->mayUseLocalCredentials($this->person, request()));
        $this->post('/forgot-password', ['email' => $this->person->email])->assertRedirect();
        Mail::assertNothingSent();

        $admin = $this->admin();
        $this->get('/login?emergency=1')->assertSee('name="password"', false)->assertSee('name="emergency" value="1"', false);
        $this->post('/login', ['email' => $admin->email, 'password' => 'synthetic-password', 'emergency' => 1])->assertRedirect();
        $this->assertAuthenticatedAs($admin);
    }

    public function test_only_a_real_completed_linked_sign_in_unblocks_required_and_configuration_changes_reset_it(): void
    {
        $admin = $this->admin();
        $this->rule->update(['mode' => 'preferred']);
        $path = '/api/admin/federation/rules/'.$this->rule->id;
        $this->recent($admin)->patchJson($path, ['mode' => 'required'])->assertUnprocessable()->assertJsonValidationErrors('mode');
        $this->assertTrue(app(LinkedIdentities::class)->lockForSignIn($this->link, $this->provider)->is($this->person));
        $this->recent($admin)->patchJson($path, ['mode' => 'required'])->assertOk();
        $this->recent($admin)->deleteJson('/api/admin/users/'.$this->person->id.'/linked-identities/'.$this->link->id)->assertUnprocessable();
        $this->recent($admin)->patchJson($path, ['mode' => 'preferred'])->assertOk();
        $this->recent($admin)->patchJson('/api/admin/federation/providers/family', ['client_id' => 'new-client'])->assertOk();
        $this->assertNull($this->provider->refresh()->tested_at);
        $this->recent($admin)->patchJson($path, ['mode' => 'required'])->assertUnprocessable()->assertJsonValidationErrors('mode');
    }

    public function test_an_administrator_must_declare_the_outage_and_the_code_session_ends_on_reenable(): void
    {
        $admin = $this->admin();
        $this->link->forceFill(['window_renewed_at' => now()->subDay()])->save();
        $this->assertFalse($this->policy->fallback($this->rule, 'email_code'));
        $this->recent($admin)->patchJson('/api/admin/federation/providers/family', ['enabled' => false])->assertOk();
        auth()->logout();
        session()->flush();
        $this->assertNotNull($this->provider->refresh()->disabled_at);
        $this->post('/login/continue', ['email' => $this->person->email])->assertRedirect();
        $page = $this->get('/login')->assertSeeInOrder(['passkey-login-mount', 'email-code-login-mount'])
            ->assertDontSee('name="password"', false)->assertDontSee('id="password-login-form"', false)
            ->assertSee('form="email-code-request-form"', false);
        $this->assertSame(1, substr_count((string) $page->getContent(), '>or</span>'));
        $this->postJson('/login/email-code', ['email' => $this->person->email])->assertOk();
        $attempt = TwoFactorAttempt::sole();
        $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $attempt->token, 'code' => $attempt->code])->assertOk()
            ->assertSessionHas(AuthenticationContext::SESSION_KEY.'.amr', ['otp']);
        $this->assertAuthenticatedAs($this->person);
        $this->assertDatabaseHas('auth_audit_log', ['event' => 'federation_fallback_sign_in', 'user_id' => $this->person->id]);
        $this->assertTrue($this->link->fresh()->window_renewed_at->eq($this->link->window_renewed_at));
        $this->get('/settings')->assertOk();
        $this->postJson('/api/passkeys/register/options')->assertForbidden();
        $this->provider->forceFill(['enabled' => true, 'revision' => 3, 'reenabled_at' => now()])->save();
        $this->get('/settings')->assertRedirect('/login');
        $this->assertGuest();
    }

    public function test_the_route_lookup_offers_an_emailed_code_exactly_where_one_would_be_sent(): void
    {
        $this->assertEmailCode(false, 'required');

        $this->rule->forceFill(['mode' => 'preferred'])->save();
        $this->assertEmailCode(true, 'preferred');

        $this->rule->forceFill(['mode' => 'required'])->save();
        $this->provider->forceFill(['enabled' => false, 'disabled_at' => now()])->save();
        $this->assertEmailCode(true, 'required, with an emailed-code fallback during a declared outage');

        config(['auth-manager.federation.website_recovery' => false]);
        $this->assertEmailCode(false, 'the deployment does not permit the fallback');
        config(['auth-manager.federation.website_recovery' => true]);

        $this->rule->forceFill(['fallback_methods' => ['passkey']])->save();
        $this->assertEmailCode(false, 'the fallback lists passkeys only');

        // The routing stays on for another domain; this address's domain matches no rule.
        DB::table('sign_in_rule_domains')->update(['domain' => 'elsewhere.example.test']);
        $this->assertEmailCode(true, 'no rule');
    }

    public function test_the_route_lookup_gives_an_emergency_administrator_and_an_unknown_address_the_same_answer(): void
    {
        $admin = $this->admin();
        $domain = explode('@', $admin->email)[1];
        DB::table('sign_in_rule_domains')->update(['domain' => $domain]);

        $known = $this->postJson('/login/route', ['email' => $admin->email])->assertOk()->assertJsonPath('email_code', false);
        $unknown = $this->postJson('/login/route', ['email' => 'nobody@'.$domain])->assertOk();
        $this->assertSame($known->getContent(), $unknown->getContent());
        $this->get('/login?emergency=1')->assertOk()->assertSee('id="email-code-login-mount"', false)->assertDontSee('data-route-url', false);
    }

    /** The lookup's answer for the person's domain, and whether a requested code really is sent. */
    private function assertEmailCode(bool $offered, string $case): void
    {
        TwoFactorAttempt::query()->delete();
        $this->travel(1)->hours(); // past the emailed-code limit for one address
        $domain = explode('@', $this->person->email)[1];
        $this->assertSame($offered, $this->postJson('/login/route', ['email' => 'routing@'.$domain])->assertOk()->json('email_code'), $case);
        $this->postJson('/login/email-code', ['email' => $this->person->email])->assertOk();
        $this->assertSame($offered ? 1 : 0, TwoFactorAttempt::count(), $case);
    }

    public function test_email_recovery_confers_no_administrative_authority(): void
    {
        $this->person->update(['user_role' => 'admin']);
        $this->link->forceFill(['window_renewed_at' => now()->subDays(7)->addMinute()])->save();
        $this->provider->forceFill(['enabled' => false, 'disabled_at' => now()])->save();
        $this->postJson('/login/email-code', ['email' => $this->person->email])->assertOk();
        $attempt = TwoFactorAttempt::sole();
        $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $attempt->token, 'code' => $attempt->code])->assertOk();
        $this->assertAuthenticatedAs($this->person);
        $this->getJson('/api/admin/federation')->assertForbidden();
        $this->get('/applications/manage')->assertForbidden();
        $this->travel(2)->minutes();
        $this->get('/settings')->assertRedirect('/login');
        $this->assertGuest();
    }

    public function test_old_codes_do_not_cross_outages_and_deployment_limits_apply(): void
    {
        $this->link->forceFill(['window_renewed_at' => now()])->save();
        $this->provider->forceFill(['enabled' => false, 'disabled_at' => now()])->save();
        config(['auth-manager.federation.website_recovery' => false]);
        $this->postJson('/login/email-code', ['email' => $this->person->email])->assertOk();
        $this->assertSame(0, TwoFactorAttempt::count());
        config(['auth-manager.federation.website_recovery' => true]);
        $this->postJson('/login/email-code', ['email' => $this->person->email])->assertOk();
        $attempt = TwoFactorAttempt::sole();
        $this->provider->forceFill(['revision' => 3])->save();
        $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $attempt->token, 'code' => $attempt->code])->assertStatus(422);
        $this->assertGuest();
    }

    public function test_a_verified_outage_passkey_renews_for_at_most_a_day_after_reenable(): void
    {
        $this->provider->forceFill(['enabled' => false, 'disabled_at' => now()])->save();
        $this->get('/login');
        $request = request();
        $request->attributes->set(FederationPolicy::SESSION, $this->policy->stamp($this->person, $this->rule));
        $this->policy->signedInLocally($request, $this->person, 'passkey', false);
        $this->assertFalse($this->policy->current($this->person));
        $this->policy->signedInLocally($request, $this->person, 'passkey', true);
        $this->assertTrue($this->policy->current($this->person));
        $this->assertNull($this->link->fresh()->last_authenticated_at);
        $this->travel(1)->hour();
        $this->provider->forceFill(['enabled' => true, 'reenabled_at' => now()])->save();
        $this->travel(1439)->minutes();
        $this->assertTrue($this->policy->current($this->person));
        $this->travel(2)->minutes();
        $this->assertFalse($this->policy->current($this->person));
    }

    public function test_the_window_uses_renewal_and_never_an_always_passkey_or_a_stale_session(): void
    {
        $this->link->forceFill(['last_authenticated_at' => now()])->save();
        $this->assertFalse($this->policy->current($this->person));
        $this->rule->update(['fallback_mode' => 'always', 'fallback_methods' => ['passkey']]);
        $this->get('/login');
        request()->attributes->set(FederationPolicy::SESSION, $this->policy->stamp($this->person, $this->rule));
        $this->policy->signedInLocally(request(), $this->person, 'passkey', true);
        $this->assertNull($this->link->fresh()->outage_verified_at);
        $this->assertFalse($this->policy->current($this->person));
        $this->link->forceFill(['window_renewed_at' => now()])->save();
        $this->travel(7 * 24 * 60 - 1)->minutes();
        $this->assertNotNull(app(UserAccountStatusService::class)->credentialVersionIfActive((string) $this->person->id));
        $this->travel(2)->minutes();
        $this->assertNull(app(UserAccountStatusService::class)->credentialVersionIfActive((string) $this->person->id));
        $this->assertTrue($this->policy->current(User::factory()->create(['email' => 'other@example.test'])));
    }

    public function test_a_fresh_upstream_sign_in_adds_a_first_passkey_and_nothing_else(): void
    {
        $this->freezeTime();
        $this->link->forceFill(['window_renewed_at' => now()])->save();
        $this->federated(now()->timestamp)->getJson('/api/session/fresh-sign-in')->assertOk()
            ->assertJsonPath('available.credentials', true)->assertJsonPath('fresh_until.credentials', now()->timestamp + FreshSignIn::seconds());
        $this->postJson('/api/passkeys/register/options')->assertOk()->assertJsonStructure(['challenge']);

        $this->mock(WebAuthnService::class)->shouldReceive('verifyRegistrationResponse')->once()->andReturnUsing(fn (): PasskeyCredential => $this->passkey());
        $this->postJson('/api/passkeys/register', ['credential' => ['id' => 'synthetic']])->assertOk();
        $this->assertDatabaseHas('auth_audit_log', ['event' => FirstPasskey::EVENT_ADDED, 'user_id' => $this->person->id]);

        // The second needs a local sign-in, which this rule doesn't allow; so does removing the first.
        $this->postJson('/api/passkeys/register/options')->assertForbidden();
        $this->postJson('/api/passkeys/register', ['credential' => ['id' => 'synthetic']])->assertForbidden();
        $this->deleteJson('/api/passkeys/'.PasskeyCredential::query()->sole()->id)->assertForbidden();
        $this->getJson('/api/session/fresh-sign-in')->assertJsonPath('available.credentials', false)->assertJsonPath('fresh_until.credentials', null);
        $this->assertSame(1, PasskeyCredential::query()->count());
    }

    public function test_a_first_passkey_needs_a_fresh_sign_in_through_the_required_provider(): void
    {
        $this->link->forceFill(['window_renewed_at' => now()])->save();
        $stale = now()->timestamp - FreshSignIn::seconds() - 1;
        $this->federated($stale)->postJson('/api/passkeys/register/options')->assertForbidden()
            ->assertJsonPath('error', 'fresh_sign_in_required')->assertJsonPath('purpose', 'credentials');
        $this->assertStringStartsWith('https://family.example.test/oauth/authorize?', (string) $this->get('/sign-in-again?purpose=credentials&return=/settings')->headers->get('Location'));

        // A rule that takes no passkeys has no use for one.
        $this->rule->forceFill(['fallback_methods' => ['email_code']])->save();
        $this->federated(now()->timestamp)->postJson('/api/passkeys/register/options')->assertForbidden();
        $this->getJson('/api/session/fresh-sign-in')->assertJsonPath('available.credentials', false);
        $this->get('/sign-in-again?purpose=credentials&return=/settings')->assertRedirect('/settings')->assertSessionHasErrors('sign_in_again');

        // A preferred rule leaves local credentials in place, so the upstream sign-in proves nothing here.
        $this->rule->forceFill(['fallback_methods' => ['passkey'], 'mode' => 'preferred'])->save();
        $this->federated(now()->timestamp)->postJson('/api/passkeys/register/options')->assertStatus(423);
        $this->assertSame(0, PasskeyCredential::query()->count());
    }

    public function test_developer_sign_in_never_replaces_a_required_provider(): void
    {
        config(['app.env' => 'local']);
        $this->post('/login/dev', ['email' => $this->person->email])->assertSessionHasErrors('email');
        $this->post('/login/dev-by-id', ['user_id' => $this->person->id])->assertSessionHasErrors('email');
        $this->assertGuest();
    }

    private function federated(int $at): static
    {
        return $this->actingAs($this->person)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $this->person->credential_version,
            FederationPolicy::SESSION => ['method' => 'upstream', 'user' => (int) $this->person->id, 'provider' => (int) $this->provider->id],
            AuthenticationContext::SESSION_KEY => ['user_id' => (string) $this->person->id, 'auth_time' => $at, 'amr' => ['fed'], 'acr' => 'single', 'presentation' => 'synthetic'],
            SharedAuthenticationContext::SESSION_KEY => ['account' => (string) $this->person->id, 'auth_time' => $at, 'amr' => ['fed'], 'acr' => 'single'],
        ]);
    }

    private function passkey(): PasskeyCredential
    {
        return PasskeyCredential::query()->create(['user_id' => $this->person->id, 'credential_id' => 'synthetic-credential', 'public_key' => 'synthetic', 'counter' => 0]);
    }
}
