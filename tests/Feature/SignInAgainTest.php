<?php

namespace Tests\Feature;

use BWH\AuthManager\Http\Controllers\SignInAgainController;
use BWH\AuthManager\Http\Middleware\EnforceAuthenticationRequest;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class SignInAgainTest extends TestCase
{
    use RefreshDatabase;

    private const string PASSWORD = 'synthetic-password';

    public function test_one_window_serves_every_purpose_and_is_clamped(): void
    {
        $this->assertSame(15 * 60, FreshSignIn::seconds());
        config(['auth-manager.sign_in.fresh_minutes' => 1]);
        $this->assertSame(5 * 60, FreshSignIn::seconds());
        config(['auth-manager.sign_in.fresh_minutes' => 90]);
        $this->assertSame(30 * 60, FreshSignIn::seconds());
    }

    public function test_status_reports_until_when_each_purpose_is_fresh(): void
    {
        $this->freezeTime();
        $admin = $this->person('admin');
        $this->signIn($admin);
        $until = now()->getTimestamp() + FreshSignIn::seconds();

        $this->getJson('/api/session/fresh-sign-in')->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJsonPath('window_seconds', FreshSignIn::seconds())
            ->assertJsonPath('fresh_until.admin', $until)
            ->assertJsonPath('fresh_until.app_access', $until)
            ->assertJsonPath('fresh_until.credentials', $until)
            // A password is never proof for viewing as someone.
            ->assertJsonPath('fresh_until.view_as', null)
            ->assertJsonPath('upstream', null)
            ->assertJsonPath('available', ['admin' => true, 'app_access' => true, 'credentials' => true, 'view_as' => true])
            ->assertJsonPath('sign_in_again_url', '/sign-in-again');

        $this->travel(FreshSignIn::seconds() + 1)->seconds();
        $this->getJson('/api/session/fresh-sign-in')->assertOk()
            ->assertJsonPath('fresh_until.admin', null)
            ->assertJsonPath('fresh_until.credentials', null);
    }

    public function test_status_names_only_the_purposes_a_member_can_use(): void
    {
        $this->signIn($this->person());

        $json = $this->getJson('/api/session/fresh-sign-in')->assertOk()->json('fresh_until');
        $this->assertSame([FreshSignIn::APP_ACCESS, FreshSignIn::CREDENTIALS], array_keys($json));
    }

    public function test_status_needs_a_signed_in_person(): void
    {
        $this->getJson('/api/session/fresh-sign-in')->assertUnauthorized();
        $this->get('/sign-in-again?purpose=admin')->assertRedirect('/login');
    }

    public function test_signing_in_again_returns_to_the_page_that_asked(): void
    {
        $admin = $this->person('admin');
        $this->signIn($admin);
        $this->travel(FreshSignIn::seconds() + 1)->seconds();

        $this->get('/sign-in-again?purpose=admin&return='.urlencode('/admin/users?subject=7#access'))
            ->assertRedirect('/login');
        $this->assertSame(FreshSignIn::ADMIN, session(SignInAgainController::SESSION_KEY.'.purpose'));
        $this->assertSame((string) $admin->id, session(EnforceAuthenticationRequest::SESSION_KEY.'.subject'));
        $this->withoutVite()->get('/login')->assertOk()->assertViewHas('reauthenticating', true)->assertViewHas('signUpApplications', []);

        $this->post('/login', ['email' => $admin->email, 'password' => self::PASSWORD])->assertRedirect('/sign-in-again/return');
        $this->get('/sign-in-again/return')->assertRedirect('/admin/users?subject=7#access');
        $this->assertFalse(session()->has(SignInAgainController::SESSION_KEY));
        $this->assertFalse(session()->has(EnforceAuthenticationRequest::SESSION_KEY));
        $this->getJson('/api/session/fresh-sign-in')->assertJsonPath('fresh_until.admin', now()->getTimestamp() + FreshSignIn::seconds());
    }

    public function test_coming_back_as_someone_else_signs_out(): void
    {
        $admin = $this->person('admin');
        $other = $this->person();
        $this->signIn($admin);
        $this->get('/sign-in-again?purpose=admin&return=/admin/users')->assertRedirect('/login');

        $this->post('/login', ['email' => $other->email, 'password' => self::PASSWORD])->assertRedirect('/sign-in-again/return');
        $this->get('/sign-in-again/return')->assertRedirect('/login')->assertSessionHasErrors('email');
        $this->assertGuest();
    }

    public function test_returning_without_signing_in_again_changes_nothing(): void
    {
        $admin = $this->person('admin');
        $this->signIn($admin);
        $this->get('/sign-in-again?purpose=admin&return=/admin/users');

        $this->get('/sign-in-again/return')->assertRedirect('/admin/users')->assertSessionHasErrors('sign_in_again');
        $this->assertAuthenticatedAs($admin);
    }

    public function test_the_return_address_must_be_a_path_on_this_provider(): void
    {
        $this->signIn($this->person('admin'));

        foreach (['https://example.com/admin', '//example.com/admin', '/\\example.com', "/admin\nX", 'admin/users', '/admin users'] as $return) {
            $this->get('/sign-in-again?purpose=admin&return='.urlencode($return))->assertRedirect('/login');
            $this->assertSame('/', session(SignInAgainController::SESSION_KEY.'.return'), $return);
        }
        $this->get('/sign-in-again?purpose=anything')->assertSessionHasErrors('purpose');
    }

    public function test_each_purpose_offers_the_methods_that_prove_it(): void
    {
        $this->signIn($this->person('admin'));

        $this->get('/sign-in-again?purpose=view_as');
        $this->assertSame(['passkey'], session(EnforceAuthenticationRequest::SESSION_KEY.'.methods'));
        $this->get('/sign-in-again?purpose=admin');
        $this->assertNull(session(EnforceAuthenticationRequest::SESSION_KEY.'.methods'));

        $this->assertNull(SignInAgainController::methods(FreshSignIn::CREDENTIALS));
        config(['auth-manager.sign_in.code_after_password' => true, 'auth-manager.sign_in.trusted_devices' => true]);
        $this->assertSame(['password', 'code', 'passkey'], SignInAgainController::methods(FreshSignIn::CREDENTIALS));
    }

    public function test_a_fresh_upstream_sign_in_counts_for_administration_and_access_lists_only(): void
    {
        $this->freezeTime();
        $admin = $this->person('admin');
        $this->actingAs($admin)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $admin->credential_version,
            SignInAgainController::SESSION_KEY => [
                'subject' => (string) $admin->id, 'purpose' => FreshSignIn::ADMIN, 'return' => '/admin/federation',
                'requested_at' => now()->getTimestamp(), 'presentation' => 'before',
            ],
            AuthenticationContext::SESSION_KEY => [
                'user_id' => (string) $admin->id, 'auth_time' => now()->getTimestamp(), 'amr' => [AuthenticationContext::AMR_FEDERATED],
                'acr' => 'single', 'presentation' => 'after',
            ],
        ]);

        $this->get('/sign-in-again/return')->assertRedirect('/admin/federation');
        $this->assertSame((string) $admin->id, session(ProviderAdministrators::CONFIRMATION_KEY.'.user_id'));
        $this->assertFalse(session()->has(RequireRecentPasskeyAuthentication::SESSION_KEY));
        $this->getJson('/api/session/fresh-sign-in')
            ->assertJsonPath('fresh_until.admin', now()->getTimestamp() + FreshSignIn::seconds())
            ->assertJsonPath('fresh_until.app_access', now()->getTimestamp() + FreshSignIn::seconds())
            ->assertJsonPath('fresh_until.view_as', null)
            ->assertJsonPath('fresh_until.credentials', null);
    }

    public function test_an_upstream_sign_in_is_never_proof_for_passkeys_or_view_as(): void
    {
        $admin = $this->person('admin');
        $this->actingAs($admin)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $admin->credential_version,
            SignInAgainController::SESSION_KEY => [
                'subject' => (string) $admin->id, 'purpose' => FreshSignIn::VIEW_AS, 'return' => '/admin/users',
                'requested_at' => now()->getTimestamp(), 'presentation' => 'before',
            ],
            AuthenticationContext::SESSION_KEY => [
                'user_id' => (string) $admin->id, 'auth_time' => now()->getTimestamp(), 'amr' => [AuthenticationContext::AMR_FEDERATED],
                'acr' => 'single', 'presentation' => 'after',
            ],
        ]);

        $this->get('/sign-in-again/return')->assertRedirect('/admin/users');
        $this->assertFalse(session()->has(ProviderAdministrators::CONFIRMATION_KEY));
    }

    public function test_only_administration_and_access_lists_can_sign_in_again_upstream(): void
    {
        foreach (FreshSignIn::PURPOSES as $purpose) {
            $this->assertTrue(SignInAgainController::allows(false, $purpose), $purpose);
        }
        $this->assertTrue(SignInAgainController::allows(true, FreshSignIn::ADMIN));
        $this->assertTrue(SignInAgainController::allows(true, FreshSignIn::APP_ACCESS));
        $this->assertFalse(SignInAgainController::allows(true, FreshSignIn::CREDENTIALS));
        $this->assertFalse(SignInAgainController::allows(true, FreshSignIn::VIEW_AS));
    }

    private function person(string $role = 'user'): User
    {
        return User::factory()->create(['user_role' => $role, 'password' => self::PASSWORD]);
    }

    private function signIn(User $user): void
    {
        $this->post('/login', ['email' => $user->email, 'password' => self::PASSWORD])->assertRedirect();
        $this->assertAuthenticatedAs($user);
    }
}
