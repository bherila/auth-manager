<?php

namespace Tests\Feature;

use BWH\Auth\Events\PasskeyLoginSucceeded;
use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\PasswordChangeProof;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use Tests\TestCase;

class VerifiedPasswordChangeTest extends TestCase
{
    use RefreshDatabase, RequiresFederatedSignIn;

    private const CHANGE = ['password' => 'new-example-password', 'password_confirmation' => 'new-example-password'];

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Mail::fake();
        config(['auth-manager.sign_in.verified_password_change' => true]);
    }

    public function test_forgot_password_code_returns_to_settings_and_can_change_once_without_enabling_reset_links(): void
    {
        $user = User::factory()->state(['user_role' => 'user', 'email' => 'person@example.test'])->create();
        $this->get('/forgot-password')->assertNotFound();
        $token = $this->postJson('/login/email-code', ['email' => $user->email, 'change_password' => true])->json('attempt_token');
        $code = TwoFactorAttempt::where('token', TwoFactorAttempt::tokenIndex($token))->sole()->code;
        $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $token, 'code' => $code])
            ->assertOk()->assertJsonPath('redirect', route('auth-manager.settings.account'));
        $this->get('/settings')->assertOk()->assertSee('data-verified="email_code"', false);
        $signedInAt = session(AuthenticationContext::SESSION_KEY.'.auth_time');
        $this->travel(60)->seconds();
        $this->putJson('/settings/password', self::CHANGE)->assertOk()->assertJsonPath('redirect', route('auth-manager.passkey-offer'));
        // Still signed in here, with the code's own time, and nothing left to change the password with.
        $this->assertAuthenticatedAs($user);
        $this->assertSame($signedInAt, session(AuthenticationContext::SESSION_KEY.'.auth_time'));
        $this->get('/passkey-offer')->assertOk();
        $this->assertTrue(Hash::check(self::CHANGE['password'], $user->fresh()->password));
        $this->assertDatabaseHas('auth_audit_log', ['event' => 'self_password_changed', 'auth_method' => 'email_code']);
        $this->putJson('/settings/password', self::CHANGE)->assertUnprocessable();
    }

    public function test_only_recent_user_verified_local_passkey_qualifies_and_explicit_wrong_password_is_rejected(): void
    {
        $user = User::factory()->state(['user_role' => 'user', 'email' => 'person@example.test'])->create(['password' => 'old-example-password']);
        $this->actingAs($user)->get('/settings')->assertSee('Verify again');
        event(new PasskeyLoginSucceeded($user, new PasskeyCredential, false));
        $this->putJson('/settings/password', self::CHANGE)->assertUnprocessable();
        event(new PasskeyLoginSucceeded($user, new PasskeyCredential, true));
        $this->get('/settings')->assertSee('data-verified="passkey"', false);
        $this->putJson('/settings/password', self::CHANGE + ['current_password' => 'wrong'])->assertUnprocessable();
        $this->putJson('/settings/password', ['password' => 'old-example-password', 'password_confirmation' => 'old-example-password'])->assertJsonValidationErrors('password');
        $this->putJson('/settings/password', self::CHANGE)->assertOk()->assertJsonMissingPath('redirect');
        $this->assertGuest();
        $this->assertDatabaseHas('auth_audit_log', ['event' => 'self_password_changed', 'auth_method' => 'passkey']);
    }

    public function test_proof_expires_and_does_not_survive_a_different_sign_in_or_a_policy_change(): void
    {
        $user = User::factory()->state(['user_role' => 'user', 'email' => 'person@example.test'])->create();
        $this->actingAs($user)->get('/settings');
        event(new PasskeyLoginSucceeded($user, new PasskeyCredential, true));
        $this->travel(301)->seconds();
        $this->putJson('/settings/password', self::CHANGE)->assertUnprocessable();
        event(new PasskeyLoginSucceeded($user, new PasskeyCredential, true));
        AuthenticationContext::record(request(), $user, ['fed'], AuthenticationRequirement::ACR_SINGLE);
        $this->putJson('/settings/password', self::CHANGE)->assertUnprocessable();
        event(new PasskeyLoginSucceeded($user, new PasskeyCredential, true));
        config(['auth-manager.sign_in.verified_password_change' => false]);
        $this->putJson('/settings/password', self::CHANGE)->assertUnprocessable();
        $this->assertSame(0, $user->fresh()->credential_version);
    }

    public function test_verification_returns_to_settings_but_does_not_itself_authorize_a_change(): void
    {
        $user = User::factory()->create(['user_role' => 'user']);
        $this->actingAs($user)->post('/settings/password/verify')->assertRedirect('/login?emergency=1')
            ->assertSessionHas('url.intended', route('auth-manager.settings.account'));
        $this->putJson('/settings/password', self::CHANGE)->assertUnprocessable();
        $this->assertTrue($user->fresh()->credential_version === 0);
    }

    public function test_mail_proof_does_not_authorize_a_change_after_an_address_change(): void
    {
        $user = User::factory()->unverified()->create(['user_role' => 'user']);
        $token = $this->postJson('/login/email-code', ['email' => $user->email])->json('attempt_token');
        $code = TwoFactorAttempt::where('token', TwoFactorAttempt::tokenIndex($token))->sole()->code;
        $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $token, 'code' => $code])->assertOk();
        User::whereKey($user->id)->update(['email' => 'changed@example.test']);
        $this->putJson('/settings/password', self::CHANGE)->assertUnprocessable();
        $this->assertSame(0, $user->fresh()->credential_version);
    }

    public function test_required_federation_cannot_use_local_proof(): void
    {
        $user = User::factory()->state(['user_role' => 'user', 'email' => 'person@example.test'])->create();
        $this->actingAs($user)->get('/settings');
        event(new PasskeyLoginSucceeded($user, new PasskeyCredential, true));
        $this->requireFederation($user);
        $this->assertNull(app(PasswordChangeProof::class)->method(request(), $user));
    }
}
