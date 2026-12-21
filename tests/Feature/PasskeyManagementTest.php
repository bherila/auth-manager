<?php

namespace Tests\Feature;

use BWH\Auth\Models\TwoFactorAttempt;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Str;
use Tests\TestCase;

class PasskeyManagementTest extends TestCase
{
    use RefreshDatabase;

    public function test_passkey_management_page_requires_an_active_authenticated_user(): void
    {
        $this->withoutVite();

        $this->get('/settings/passkeys')->assertRedirect('/login');

        $activeUser = User::factory()->create(['user_role' => 'user']);
        // Passkeys are managed on the account page; the old address goes there.
        $this->actingAs($activeUser)
            ->get('/settings/passkeys')
            ->assertRedirect(route('auth-manager.settings.account').'#passkeys');
        $this->actingAs($activeUser)
            ->get('/settings')
            ->assertOk()
            ->assertSee('id="passkeys"', false)
            ->assertSee('passkey-management-mount', false)
            ->assertSee('sign-in-again-mount', false);

        $disabledUser = User::factory()->create([
            'user_role' => 'user',
            'disabled_at' => now(),
        ]);
        $this->actingAs($disabledUser)
            ->get('/settings/passkeys')
            ->assertForbidden();
    }

    public function test_passkey_registration_requires_a_recent_credential_verification(): void
    {
        $user = User::factory()->create(['user_role' => 'user']);

        $this->postJson('/api/passkeys/register/options')->assertUnauthorized();

        $response = $this->actingAs($user)
            ->postJson('/api/passkeys/register/options')
            ->assertStatus(423)
            ->assertJsonPath('error', 'password_confirmation_required');

        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));

        $this->actingAs($user)
            ->deleteJson('/api/passkeys/1')
            ->assertForbidden()
            ->assertJsonPath('message', 'Please sign in again before managing passkeys.');

        $this->withSession([
            RequireRecentPasskeyAuthentication::SESSION_KEY => [
                'user_id' => (string) $user->getAuthIdentifier(),
                'authenticated_at' => now()->subSeconds(FreshSignIn::seconds() + 60)->getTimestamp(),
            ],
        ])->actingAs($user)
            ->postJson('/api/passkeys/register/options')
            ->assertStatus(423);

        $this->withSession([
            RequireRecentPasskeyAuthentication::SESSION_KEY => [
                'user_id' => (string) $user->getAuthIdentifier(),
                'authenticated_at' => now()->addSecond()->getTimestamp(),
            ],
        ])->actingAs($user)
            ->postJson('/api/passkeys/register/options')
            ->assertStatus(423);

        $otherUser = User::factory()->create(['user_role' => 'user']);
        $this->withSession([
            RequireRecentPasskeyAuthentication::SESSION_KEY => [
                'user_id' => (string) $otherUser->getAuthIdentifier(),
                'authenticated_at' => now()->getTimestamp(),
            ],
        ])->actingAs($user)
            ->postJson('/api/passkeys/register/options')
            ->assertStatus(423);
    }

    public function test_a_fresh_password_login_can_start_passkey_registration(): void
    {
        $user = User::factory()->create([
            'user_role' => 'user',
            'password' => bcrypt('synthetic-password'),
        ]);

        $this->post('/login', [
            'email' => $user->email,
            'password' => 'synthetic-password',
        ])->assertRedirect('/');

        $authentication = session(RequireRecentPasskeyAuthentication::SESSION_KEY);
        $this->assertSame((string) $user->getAuthIdentifier(), $authentication['user_id']);
        $this->assertIsInt($authentication['authenticated_at']);
        $this->assertGreaterThanOrEqual(now()->subSecond()->getTimestamp(), $authentication['authenticated_at']);
        $this->assertLessThanOrEqual(now()->getTimestamp(), $authentication['authenticated_at']);

        $this->postJson('/api/passkeys/register/options')
            ->assertOk()
            ->assertJsonStructure(['challenge', 'rp', 'user']);
    }

    public function test_a_verified_email_code_can_start_passkey_registration(): void
    {
        $user = User::factory()->create(['user_role' => 'user']);
        $attempt = TwoFactorAttempt::createForUser($user);

        $this->postJson('/api/auth/two-factor/verify', [
            'attempt_token' => $attempt->token,
            'code' => $attempt->code,
        ])
            ->assertOk()
            ->assertJsonPath('success', true);

        $authentication = session(RequireRecentPasskeyAuthentication::SESSION_KEY);
        $this->assertSame((string) $user->getAuthIdentifier(), $authentication['user_id']);
        $this->assertIsInt($authentication['authenticated_at']);

        $this->postJson('/api/passkeys/register/options')
            ->assertOk()
            ->assertJsonStructure(['challenge', 'rp', 'user']);
    }

    public function test_a_remembered_session_cannot_gain_freshness_from_an_invalid_password_attempt(): void
    {
        $user = User::factory()->create([
            'user_role' => 'user',
            'password' => bcrypt('synthetic-password'),
            'remember_token' => Str::random(60),
        ]);
        $guard = Auth::guard();
        $recaller = implode('|', [
            $user->getAuthIdentifier(),
            $user->getRememberToken(),
            $guard->hashPasswordForCookie($user->getAuthPassword()),
        ]);

        $this->withCookie($guard->getRecallerName(), $recaller)
            ->post('/login', [
                'email' => $user->email,
                'password' => 'not-the-password',
            ])
            ->assertSessionHasErrors('email');

        $this->assertAuthenticatedAs($user);
        $this->assertNull(session(RequireRecentPasskeyAuthentication::SESSION_KEY));

        $this->postJson('/api/passkeys/register/options')
            ->assertUnauthorized()
            ->assertJsonPath('message', 'Unauthenticated.');
        $this->assertGuest();
    }
}
