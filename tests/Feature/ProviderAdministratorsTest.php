<?php

namespace Tests\Feature;

use BWH\Auth\Http\Middleware\RequirePasswordConfirmation;
use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\DirectoryAdminService;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Laravel\Passport\ClientRepository;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Tests\Concerns\DelegatesAdministration;
use Tests\TestCase;

class ProviderAdministratorsTest extends TestCase
{
    use DelegatesAdministration;
    use RefreshDatabase;

    public function test_provider_authority_can_be_granted_and_revoked_without_changing_application_permissions(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create(['user_role' => 'user,impersonate:example-app']);
        $password = $target->password;
        $this->recent($admin)->putJson($this->url($target), $this->change($target, true))->assertOk()->assertJsonPath('user.roles', ['user', 'impersonate:example-app', 'admin']);
        $this->assertSame(1, $target->fresh()->credential_version);
        $this->assertSame(0, DB::table('oauth_client_grants')->count());
        $this->recent($admin)->putJson($this->url($target), $this->change($target->fresh(), false))->assertOk()->assertJsonPath('user.roles', ['user', 'impersonate:example-app']);
        $this->assertSame(2, $target->fresh()->credential_version);
        $this->assertSame($password, $target->fresh()->password);
        $records = AuthAuditLog::query()->where('event', DirectoryAdminService::EVENT_ADMINISTRATOR_CHANGED)->orderBy('id')->get();
        $this->assertCount(2, $records);
        $this->assertSame([$admin->id, $admin->id], $records->pluck('acting_user_id')->all());
        $this->assertSame([$target->id, $target->id], $records->pluck('user_id')->all());
        $this->assertTrue($records[0]->metadata['administrator']);
        $this->assertFalse($records[1]->metadata['administrator']);
    }

    public function test_ordinary_and_application_only_administrators_cannot_elevate_themselves_or_others(): void
    {
        $target = User::factory()->create();
        $this->putJson($this->url($target), $this->change($target, true))->assertUnauthorized();
        RegisteredApplication::query()->create(['key' => 'example-app', 'name' => 'Example Application', 'launch_url' => 'https://app.example.test', 'enabled' => true]);
        foreach (['', 'access-manage:example-app', 'access-manage:*,access-directory:*,access-invite:*'] as $roles) {
            $actor = $this->delegate(User::factory()->create(['user_role' => 'user']), $roles);
            $this->recent($actor)->putJson($this->url($target), $this->change($target, true))->assertForbidden();
            $this->recent($actor)->putJson($this->url($actor), $this->change($actor, true))->assertForbidden();
        }
        $actor = User::factory()->create(['user_role' => 'admin', 'disabled_at' => now()]);
        $this->recent($actor)->putJson($this->url($target), $this->change($target, true))->assertForbidden();
        $this->assertFalse($target->fresh()->hasRole('admin'));
    }

    public function test_recent_confirmation_is_actor_bound_and_never_accepts_old_or_future_timestamps(): void
    {
        // A proof one second in the future must stay in the future: a tick mid-test made it now.
        $this->freezeTime();
        $admin = User::factory()->create(['user_role' => 'admin', 'password' => 'synthetic-administrator-password']);
        $target = User::factory()->create();
        $this->actingAs($admin)->putJson($this->url($target), $this->change($target, true))->assertForbidden();
        foreach ([['user_id' => (string) $admin->id, 'authenticated_at' => now()->subSeconds(FreshSignIn::seconds() + 1)->timestamp],
            ['user_id' => (string) $admin->id, 'authenticated_at' => now()->addSecond()->timestamp],
            ['user_id' => (string) $target->id, 'authenticated_at' => now()->timestamp]] as $proof) {
            $this->withSession([RequireRecentPasskeyAuthentication::SESSION_KEY => $proof])->putJson($this->url($target), $this->change($target, true))->assertForbidden();
        }
        $this->post('/api/admin/confirm', ['password' => 'synthetic-administrator-password'])->assertNotFound();
        $this->withSession([RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $admin->id, 'authenticated_at' => now()->timestamp]])
            ->putJson($this->url($target), $this->change($target, true))->assertOk();
    }

    /**
     * An administrator who signs in only by email (no usable password) finishes through the
     * emailed link, which ends in a redirect rather than the JSON code response. The link
     * is a sign-in, so it is the recent sign-in an authority change asks for.
     */
    public function test_a_secret_bearing_email_link_sign_in_is_recent_administrator_proof(): void
    {
        $this->freezeTime();
        $admin = User::factory()->create(['user_role' => 'admin', 'password' => bin2hex(random_bytes(32))]);
        $target = User::factory()->create();
        $attempt = TwoFactorAttempt::createForUser($admin);
        $this->assertIsString($attempt->linkSecret());
        $signedInAt = now()->timestamp;

        // The token alone, which the browser that started the attempt holds, finishes nothing.
        $this->post("/api/auth/two-factor/confirm/{$attempt->token}")->assertRedirect();
        $this->assertGuest();
        $this->post("/api/auth/two-factor/confirm/{$attempt->token}?secret=".urlencode((string) $attempt->linkSecret()))->assertRedirect();
        $this->assertAuthenticatedAs($admin);
        $this->assertSame(['otp'], session(AuthenticationContext::SESSION_KEY.'.amr'));
        $this->assertSame(['user_id' => (string) $admin->id, 'authenticated_at' => $signedInAt], session(RequireRecentPasskeyAuthentication::SESSION_KEY));
        // A sign-in, not a confirmation of a password or a passkey.
        $this->assertFalse(session()->has('auth.password_confirmed_at'));
        $this->assertFalse(session()->has(RequirePasswordConfirmation::PASSKEY_SESSION_KEY));
        $this->assertFalse(session()->has(ProviderAdministrators::CONFIRMATION_KEY));

        // Later requests keep the original credential time rather than refreshing it.
        $this->travel(120)->seconds();
        $this->getJson('/api/admin/users')->assertOk();
        $this->assertSame($signedInAt, session(RequireRecentPasskeyAuthentication::SESSION_KEY.'.authenticated_at'));
        $this->putJson($this->url($target), $this->change($target, true))->assertOk();
        $this->travel(FreshSignIn::seconds() - 120 + 1)->seconds();
        $this->putJson($this->url($target), $this->change($target->fresh(), false))->assertForbidden()
            ->assertJsonPath('error', FreshSignIn::REQUIRED)->assertJsonPath('purpose', FreshSignIn::ADMIN);
        $this->assertTrue($target->fresh()->hasRole('admin'));
    }

    public function test_an_email_link_sign_in_is_proof_only_for_the_account_it_signed_in(): void
    {
        $this->freezeTime();
        $admin = User::factory()->create(['user_role' => 'admin']);
        $other = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create();
        $attempt = TwoFactorAttempt::createForUser($other);
        $this->post("/api/auth/two-factor/confirm/{$attempt->token}?secret=".urlencode((string) $attempt->linkSecret()))->assertRedirect();
        $this->assertAuthenticatedAs($other);
        $proof = session(RequireRecentPasskeyAuthentication::SESSION_KEY);
        $this->assertSame((string) $other->id, $proof['user_id']);

        // Another administrator's session carrying that proof is not recently signed in.
        $this->actingAs($admin)->withSession([EnsureCredentialVersion::SESSION_KEY => 0, RequireRecentPasskeyAuthentication::SESSION_KEY => $proof])
            ->putJson($this->url($target), $this->change($target, true))->assertForbidden();
        $this->assertFalse($target->fresh()->hasRole('admin'));
    }

    public function test_self_demotion_keeps_ordinary_sign_in_and_ends_the_old_administrator_session(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->putJson($this->url($admin), $this->change($admin, false))->assertOk()->assertJsonPath('redirect', route('auth-manager.login'));
        $this->assertGuest();
        $this->assertSame(['user'], $admin->fresh()->roleNames());
        $this->assertTrue($admin->fresh()->canLogin());
        $this->actingAs($admin->fresh())->withSession([EnsureCredentialVersion::SESSION_KEY => 0])->getJson('/api/admin/users')->assertUnauthorized();
    }

    public function test_disabled_or_deleted_administrators_do_not_satisfy_recovery_safeguard(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        User::factory()->create(['user_role' => 'admin', 'disabled_at' => now()]);
        User::factory()->create(['user_role' => 'admin', 'deleted_at' => now()]);
        $this->recent($admin)->putJson($this->url($admin), $this->change($admin, false))->assertUnprocessable()->assertJsonValidationErrors('user');
        $this->postJson("/api/admin/users/{$admin->id}/disable")->assertUnprocessable();
        $this->deleteJson("/api/admin/users/{$admin->id}")->assertUnprocessable();
        $this->artisan('auth-manager:user-roles', ['user' => (string) $admin->id, '--remove' => ['admin']])->assertFailed();
        $this->assertTrue($admin->fresh()->hasRole('admin'));
    }

    public function test_disabled_targets_cannot_be_promoted_but_can_have_old_authority_removed(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $disabled = User::factory()->create(['user_role' => 'user', 'disabled_at' => now()]);
        $this->recent($admin)->putJson($this->url($disabled), $this->change($disabled, true))->assertUnprocessable();
        $this->artisan('auth-manager:user-roles', ['user' => (string) $disabled->id, '--add' => ['admin']])->assertFailed();
        $disabled->forceFill(['user_role' => 'admin'])->save();
        $this->putJson($this->url($disabled), $this->change($disabled, false))->assertOk();
        $this->assertNotNull($disabled->fresh()->disabled_at);
        $deleted = User::factory()->create(['deleted_at' => now()]);
        $this->putJson($this->url($deleted), $this->change($deleted, true))->assertNotFound();
    }

    public function test_stale_role_disable_and_delete_requests_fail_explicitly_without_new_audits(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create();
        $old = app(ProviderAdministrators::class)->revision($target);
        $this->artisan('auth-manager:user-roles', ['user' => (string) $target->id, '--add' => ['admin']])->assertSuccessful();
        $this->recent($admin)->putJson($this->url($target), ['administrator' => false, 'expected_revision' => $old])->assertConflict();
        $this->postJson("/api/admin/users/{$target->id}/disable", ['expected_revision' => $old])->assertConflict();
        $this->deleteJson("/api/admin/users/{$target->id}", ['expected_revision' => $old])->assertConflict();
        $this->assertTrue($target->fresh()->hasRole('admin'));
        $this->assertNull($target->fresh()->disabled_at);
        $this->assertSame(0, AuthAuditLog::where('auth_method', 'admin')->count());
    }

    public function test_a_role_confirmation_cannot_apply_after_the_displayed_name_or_address_changes(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create();
        foreach (['name' => 'Changed synthetic name', 'email' => 'changed-label@example.test'] as $field => $value) {
            $revision = app(ProviderAdministrators::class)->revision($target->fresh());
            $this->recent($admin)->patchJson("/api/admin/users/{$target->id}/{$field}", [$field => $value])->assertOk();
            $this->putJson($this->url($target), ['administrator' => true, 'expected_revision' => $revision])->assertConflict();
            $this->assertFalse($target->fresh()->hasRole('admin'));
        }
        $this->assertSame(0, AuthAuditLog::where('event', DirectoryAdminService::EVENT_ADMINISTRATOR_CHANGED)->count());
    }

    public function test_role_changes_revoke_every_old_session_and_pending_credential_path(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create(['remember_token' => 'synthetic-remember-token']);
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Example', ['https://app.example.test/oauth/callback']);
        DB::table('oauth_access_tokens')->insert(['id' => 'synthetic-token', 'user_id' => $target->id, 'client_id' => $client->id, 'scopes' => '[]', 'revoked' => false, 'credential_version' => 0]);
        DB::table('sessions')->insert(['id' => 'synthetic-session', 'user_id' => $target->id, 'payload' => 'unused', 'last_activity' => time()]);
        DB::table('trusted_devices')->insert(['user_id' => $target->id, 'token_hash' => hash('sha256', 'synthetic-device'), 'credential_version' => 0, 'expires_at' => now()->addDay()]);
        DB::table('auth_two_factor_attempts')->insert(['user_id' => $target->id, 'token' => 'synthetic-code-attempt', 'code' => '123456', 'expires_at' => now()->addMinute()]);
        DB::table('password_reset_tokens')->insert(['email' => $target->email, 'token' => 'synthetic-reset']);
        $this->recent($admin)->putJson($this->url($target), $this->change($target, true))->assertOk();
        $this->assertTrue((bool) DB::table('oauth_access_tokens')->value('revoked'));
        $this->assertNull($target->fresh()->remember_token);
        foreach (['sessions', 'trusted_devices', 'auth_two_factor_attempts', 'password_reset_tokens'] as $table) {
            $this->assertSame(0, DB::table($table)->count());
        }
    }

    public function test_actor_authority_is_rechecked_after_locking_even_if_middleware_saw_the_old_role(): void
    {
        $actor = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create();
        $request = Request::create('/api/admin/users');
        DB::table('users')->where('id', $actor->id)->update(['user_role' => 'user', 'credential_version' => 1]);
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Example', ['https://app.example.test/oauth/callback']);
        foreach (['disable', 'tombstone', 'changeAdministrator', 'changeName', 'changeEmail', 'enable', 'resetPassword', 'removePasskeys', 'sendRecovery', 'sendEmailProof', 'grantClient', 'revokeClient', 'create'] as $method) {
            try {
                if ($method === 'changeAdministrator') {
                    app(DirectoryAdminService::class)->changeAdministrator($request, $actor, $target, true, app(ProviderAdministrators::class)->revision($target));
                } elseif ($method === 'create') {
                    app(DirectoryAdminService::class)->create($request, $actor, ['name' => 'Synthetic', 'email' => 'new@example.test', 'password' => 'synthetic-password', 'enabled' => true, 'client_ids' => []]);
                } elseif (in_array($method, ['changeName', 'changeEmail', 'resetPassword'], true)) {
                    app(DirectoryAdminService::class)->{$method}($request, $actor, $target, $method === 'changeEmail' ? 'changed@example.test' : 'Changed synthetic value');
                } elseif (in_array($method, ['grantClient', 'revokeClient'], true)) {
                    app(DirectoryAdminService::class)->{$method}($request, $actor, $target, $client);
                } else {
                    app(DirectoryAdminService::class)->{$method}($request, $actor, $target);
                }
                $this->fail('A stale administrator mutation was accepted.');
            } catch (HttpException $failure) {
                $this->assertSame(403, $failure->getStatusCode());
            }
        }
        $this->assertFalse($target->fresh()->hasRole('admin'));
        $this->assertNull($target->fresh()->disabled_at);
    }

    /**
     * A fresh upstream sign-in is recorded as an administration confirmation (SignInAgainController).
     * It proves authority changes only: it must not refresh passkey-enrollment proof, and it ends
     * when the administrator's credentials change.
     */
    public function test_administrator_confirmation_does_not_refresh_stale_passkey_enrollment_proof(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create();
        $old = ['user_id' => (string) $admin->id, 'authenticated_at' => now()->subMinutes(40)->timestamp];
        $confirmation = ['user_id' => (string) $admin->id, 'credential_version' => (int) $admin->credential_version, 'authenticated_at' => now()->timestamp];
        $this->actingAs($admin)->withSession([
            RequireRecentPasskeyAuthentication::SESSION_KEY => $old,
            ProviderAdministrators::CONFIRMATION_KEY => $confirmation,
        ]);
        $this->postJson('/api/passkeys/register/options')->assertStatus(423)
            ->assertJsonPath('error', 'password_confirmation_required');
        $this->assertSame($old, session(RequireRecentPasskeyAuthentication::SESSION_KEY));
        $this->putJson($this->url($target), $this->change($target, true))->assertOk();

        $other = User::factory()->create();
        $this->withSession([ProviderAdministrators::CONFIRMATION_KEY => ['credential_version' => (int) $admin->credential_version + 1] + $confirmation])
            ->putJson($this->url($other), $this->change($other, true))->assertForbidden()
            ->assertJsonPath('error', FreshSignIn::REQUIRED);
    }

    public function test_a_password_challenge_started_before_an_admin_reset_cannot_create_a_new_session_afterward(): void
    {
        config(['auth-manager.sign_in.code_after_password' => true, 'auth-manager.sign_in.code_only' => false]);
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create(['user_role' => 'admin', 'password' => 'old-synthetic-password']);
        $this->post('/login', ['email' => $target->email, 'password' => 'old-synthetic-password'])->assertRedirect();
        $attempt = TwoFactorAttempt::query()->where('user_id', $target->id)->sole();
        $this->recentlySignedIn($admin)->withSession([EnsureCredentialVersion::SESSION_KEY => 0])
            ->putJson("/api/admin/users/{$target->id}/password", ['password' => 'new-synthetic-password', 'password_confirmation' => 'new-synthetic-password'])->assertOk();
        $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $attempt->token, 'code' => $attempt->code])->assertUnprocessable();
        $this->assertAuthenticatedAs($admin);
        $this->assertSame(0, DB::table('auth_two_factor_attempts')->where('user_id', $target->id)->count());
    }

    public function test_self_password_rotation_clears_old_pending_codes_and_reset_links(): void
    {
        $user = User::factory()->create(['password' => 'old-synthetic-password', 'user_role' => 'user']);
        DB::table('auth_two_factor_attempts')->insert(['user_id' => $user->id, 'token' => 'old-self-attempt', 'code' => '123456', 'expires_at' => now()->addMinute()]);
        DB::table('password_reset_tokens')->insert(['email' => $user->email, 'token' => 'old-self-reset']);
        $this->actingAs($user)->putJson('/settings/password', ['current_password' => 'old-synthetic-password', 'password' => 'new-synthetic-password', 'password_confirmation' => 'new-synthetic-password'])->assertOk();
        $this->assertGuest();
        $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => 'old-self-attempt', 'code' => '123456'])->assertUnprocessable();
        $this->assertSame(0, DB::table('password_reset_tokens')->count());
    }

    private function recent(User $actor): static
    {
        return $this->actingAs($actor)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $actor->credential_version,
            RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $actor->id, 'authenticated_at' => now()->timestamp],
        ]);
    }

    private function url(User $user): string
    {
        return "/api/admin/users/{$user->id}/provider-administrator";
    }

    /** @return array{administrator: bool, expected_revision: string} */
    private function change(User $user, bool $administrator): array
    {
        return ['administrator' => $administrator, 'expected_revision' => app(ProviderAdministrators::class)->revision($user->fresh())];
    }
}
