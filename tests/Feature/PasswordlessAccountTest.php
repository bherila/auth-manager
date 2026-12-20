<?php

namespace Tests\Feature;

use BWH\Auth\Events\PasskeyLoginSucceeded;
use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\AuthManager\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use Tests\TestCase;

class PasswordlessAccountTest extends TestCase
{
    use RefreshDatabase;

    private User $user;

    private PasskeyCredential $key;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Mail::fake();
        config(['auth-manager.sign_in.verified_password_change' => true, 'auth-manager.sign_in.passwordless' => true]);
        $this->user = User::factory()->create(['user_role' => 'user', 'email' => 'person@example.test', 'password' => 'old-example-password']);
        $this->key = PasskeyCredential::query()->create(['user_id' => $this->user->id, 'credential_id' => 'synthetic', 'public_key' => 'synthetic', 'counter' => 0]);
        $this->actingAs($this->user)->get('/settings')->assertOk();
    }

    private function verify(): void
    {
        event(new PasskeyLoginSucceeded($this->user, $this->key, true));
    }

    public function test_explicit_removal_ends_sessions_and_email_verification_can_restore_a_new_password(): void
    {
        $this->verify();
        $this->get('/settings')->assertSee('Remove password');
        $this->deleteJson('/settings/password')->assertJsonValidationErrors('confirm_removal');
        $this->delete('/settings/password', ['confirm_removal' => '1'])->assertRedirect('/login');
        $this->assertGuest();
        $this->assertNotNull($this->user->fresh()->password_removed_at);
        $this->assertSame(1, $this->user->fresh()->credential_version);
        $this->assertDatabaseHas('auth_audit_log', ['event' => 'self_password_removed', 'auth_method' => 'passkey']);
        $this->post('/login', ['email' => $this->user->email, 'password' => 'old-example-password'])->assertSessionHasErrors('email');
        $this->assertGuest();
        $token = $this->postJson('/login/email-code', ['email' => $this->user->email])->json('attempt_token');
        $code = TwoFactorAttempt::where('token', TwoFactorAttempt::tokenIndex($token))->sole()->code;
        $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $token, 'code' => $code])->assertOk();
        $this->get('/settings')->assertSee('Set a password');
        $this->deleteJson('/api/passkeys/'.$this->key->id)->assertStatus(422);
        $this->assertDatabaseCount('webauthn_credentials', 1);
        $this->putJson('/settings/password', ['password' => 'another-example-password', 'password_confirmation' => 'another-example-password'])->assertOk();
        $this->assertNull($this->user->fresh()->password_removed_at);
        $this->assertTrue(Hash::check('another-example-password', $this->user->fresh()->password));
    }

    public function test_passwordless_requires_opt_in_and_fresh_verified_passkey_and_a_recovery_address(): void
    {
        $data = ['confirm_removal' => true];
        $this->deleteJson('/settings/password', $data)->assertUnprocessable();
        $this->verify();
        config(['auth-manager.sign_in.passwordless' => false]);
        $this->deleteJson('/settings/password', $data)->assertUnprocessable();
        config(['auth-manager.sign_in.passwordless' => true, 'auth-manager.sign_in.code_only' => false]);
        $this->deleteJson('/settings/password', $data)->assertUnprocessable();
        config(['auth-manager.sign_in.code_only' => true]);
        User::whereKey($this->user->id)->update(['email_verified_at' => null]);
        $this->deleteJson('/settings/password', $data)->assertUnprocessable();
        $this->assertSame(0, $this->user->fresh()->credential_version);
    }

    public function test_removed_verifying_key_cannot_be_replaced_by_a_different_enrollment(): void
    {
        $this->verify();
        $this->key->delete();
        PasskeyCredential::query()->create(['user_id' => $this->user->id, 'credential_id' => 'second', 'public_key' => 'synthetic', 'counter' => 0]);
        $this->deleteJson('/settings/password', ['confirm_removal' => true])->assertUnprocessable();
        $this->assertSame(0, $this->user->fresh()->credential_version);
    }
}
