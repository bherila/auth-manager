<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Http\Controllers\OAuthUserController;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Mail\EmailProofMail;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\DirectoryAdminService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Mail\Events\MessageSending;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Str;
use Laravel\Passport\AccessToken;
use Laravel\Passport\ClientRepository;
use RuntimeException;
use Tests\TestCase;

class DirectoryAdminTest extends TestCase
{
    use RefreshDatabase;

    public function test_directory_administration_requires_an_active_provider_admin(): void
    {
        $this->get('/admin/users')->assertRedirect('/login');
        $this->getJson('/api/admin/users')->assertUnauthorized();

        $nonAdmin = User::factory()->create(['user_role' => 'user']);
        $this->actingAs($nonAdmin)->get('/admin/users')->assertForbidden();
        $this->actingAs($nonAdmin)->getJson('/api/admin/users')->assertForbidden();

        $disabledAdmin = User::factory()->create([
            'user_role' => 'admin',
            'disabled_at' => now(),
        ]);
        $this->actingAs($disabledAdmin)->getJson('/api/admin/users')->assertForbidden();
    }

    public function test_a_new_login_binds_the_session_to_the_current_credential_version(): void
    {
        $user = User::factory()->create([
            'user_role' => 'user',
            'credential_version' => 3,
            'password' => Hash::make('current-password'),
        ]);

        $this->post('/login', [
            'email' => $user->email,
            'password' => 'current-password',
        ])->assertRedirect('/');

        $this->assertAuthenticatedAs($user);
        $this->assertSame(3, session(EnsureCredentialVersion::SESSION_KEY));
    }

    public function test_admin_page_and_list_explain_the_provider_and_application_boundary(): void
    {
        $this->withoutVite();
        $admin = User::factory()->create(['user_role' => 'admin']);
        $disabled = User::factory()->create(['user_role' => 'user', 'disabled_at' => now()]);
        $clientId = $this->client('Example Application');

        $this->actingAs($admin)
            ->get('/admin/users')
            ->assertOk()
            ->assertSee('A selected grant permits OAuth, but never creates a record inside a connected application.');
        $this->actingAs($admin)
            ->get('/')
            ->assertOk()
            ->assertSee('data-nav="people"', false);

        $response = $this->actingAs($admin)->getJson('/api/admin/users')->assertOk();
        $this->assertTrue($response->headers->hasCacheControlDirective('no-store'));
        $this->assertTrue($response->headers->hasCacheControlDirective('private'));
        $users = collect($response->json('users'))->keyBy('id');

        $this->assertSame('active', $users->get($admin->id)['status']);
        $this->assertSame('disabled', $users->get($disabled->id)['status']);
        $this->assertSame($clientId, $response->json('clients.0.id'));
        $this->assertSame('Example Application', $response->json('clients.0.name'));
    }

    public function test_admin_password_writes_respect_the_bcrypt_byte_limit(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create();
        $password = str_repeat('é', 36).'a';
        $fields = ['password' => $password, 'password_confirmation' => $password];
        $this->recentlySignedIn($admin)->postJson('/api/admin/users', $fields + $this->newPerson())
            ->assertUnprocessable()->assertJsonValidationErrors('password');
        $this->recentlySignedIn($admin)->putJson("/api/admin/users/{$target->id}/password", $fields)
            ->assertUnprocessable()->assertJsonValidationErrors('password');
        $this->assertSame($target->password, $target->fresh()->password);

        $exact = str_repeat('é', 36);
        $this->putJson("/api/admin/users/{$target->id}/password", ['password' => $exact, 'password_confirmation' => $exact])->assertOk();
    }

    public function test_admin_can_create_a_person_with_explicit_initial_grants(): void
    {
        Mail::fake();
        $admin = User::factory()->create(['user_role' => 'admin']);
        $clientId = $this->client();

        $response = $this->recentlySignedIn($admin)->postJson('/api/admin/users', [
            'name' => 'New Person',
            'email' => 'new-person@example.test',
            'password' => 'long-temporary-password',
            'password_confirmation' => 'long-temporary-password',
            'enabled' => true,
            'client_ids' => [$clientId],
        ])->assertCreated()
            ->assertJsonPath('user.email_verified', false)
            ->assertJsonPath('email_proof_sent', true);

        $subject = $response->json('user.id');
        // An administrator typed the address: the person is asked to prove it from the mailbox.
        Mail::assertSent(EmailProofMail::class, fn (EmailProofMail $mail): bool => $mail->hasTo('new-person@example.test')
            && str_contains($mail->render(), 'Confirm my email address') && ! str_contains($mail->render(), 'New Person'));
        Mail::assertSentCount(1);
        $this->assertNull(User::query()->findOrFail($subject)->email_verified_at);
        $this->assertDatabaseHas('auth_audit_log', [
            'user_id' => $subject,
            'acting_user_id' => $admin->id,
            'event' => DirectoryAdminService::EVENT_EMAIL_PROOF_SENT,
            'email' => 'new-person@example.test',
        ]);
        $this->assertDatabaseHas('users', [
            'id' => $subject,
            'email' => 'new-person@example.test',
            'user_role' => 'user',
            'disabled_at' => null,
        ]);
        $this->assertDatabaseHas('oauth_client_grants', [
            'subject' => $subject,
            'oauth_client_id' => $clientId,
        ]);
        $this->assertDatabaseHas('auth_audit_log', [
            'user_id' => $subject,
            'acting_user_id' => $admin->id,
            'event' => DirectoryAdminService::EVENT_USER_CREATED,
            'succeeded' => true,
        ]);
    }

    public function test_a_disabled_new_account_is_created_without_a_confirmation_link(): void
    {
        Mail::fake();
        $admin = User::factory()->create(['user_role' => 'admin']);

        $this->recentlySignedIn($admin)->postJson('/api/admin/users', $this->newPerson(enabled: false))
            ->assertCreated()
            ->assertJsonPath('user.status', 'disabled')
            ->assertJsonPath('email_proof_sent', false);

        Mail::assertNothingSent();
        $this->assertSame(0, AuthAuditLog::query()->where('event', DirectoryAdminService::EVENT_EMAIL_PROOF_SENT)->count());
    }

    public function test_an_account_is_still_created_when_the_confirmation_mail_fails(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        Event::listen(MessageSending::class, static fn (): never => throw new RuntimeException('Synthetic transport failure.'));

        $this->recentlySignedIn($admin)->postJson('/api/admin/users', $this->newPerson())
            ->assertCreated()
            ->assertJsonPath('email_proof_sent', false);

        $this->assertDatabaseHas('users', ['email' => 'new-person@example.test', 'email_verified_at' => null]);
        $this->assertSame(0, AuthAuditLog::query()->where('event', DirectoryAdminService::EVENT_EMAIL_PROOF_SENT)->count());
    }

    public function test_provider_name_edit_is_audited_and_visible_to_consumers_without_changing_authorization(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create(['name' => 'Original Display', 'user_role' => 'user']);
        $original = $target->refresh()->getAttributes();
        $name = str_repeat('N', 255);

        $this->actingAs($admin)->patchJson("/api/admin/users/{$target->id}/name", [
            'name' => $name,
            'user_role' => 'admin',
            'email' => 'unrequested@example.test',
        ])->assertOk()->assertJsonPath('user.name', $name)->assertJsonPath('user.roles', ['user']);

        $target->refresh();
        foreach (['email', 'password', 'user_role', 'credential_version', 'remember_token'] as $attribute) {
            $this->assertSame($original[$attribute] ?? null, $target->getAttribute($attribute));
        }
        $this->assertDatabaseHas('auth_audit_log', [
            'user_id' => $target->id,
            'acting_user_id' => $admin->id,
            'event' => DirectoryAdminService::EVENT_NAME_CHANGED,
            'succeeded' => true,
        ]);
        $this->assertSame(['previous_name' => 'Original Display', 'name' => $name],
            AuthAuditLog::query()->where('event', DirectoryAdminService::EVENT_NAME_CHANGED)->sole()->metadata);

        // Preserve the authenticated token generation while checking payload without signing-key setup.
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Example Consumer', ['https://consumer.example.test/oauth/callback']);
        $tokenId = 'synthetic-directory-token';
        DB::table('oauth_access_tokens')->insert([
            'id' => $tokenId, 'user_id' => $target->id, 'client_id' => $client->id,
            'scopes' => '[]', 'revoked' => false, 'credential_version' => (int) $target->credential_version,
        ]);
        $target->withAccessToken(new AccessToken(['oauth_scopes' => ['identity:read'], 'oauth_access_token_id' => $tokenId,
            'oauth_client_id' => $client->id, 'oauth_user_id' => (string) $target->id]));
        $request = Request::create('/api/oauth/user');
        $request->setUserResolver(fn (): User => $target);
        $identity = app(OAuthUserController::class)($request)->getData(true);
        $this->assertSame($name, $identity['name']);
        $this->assertSame((string) $target->id, $identity['sub']);
    }

    public function test_name_edit_requires_an_active_provider_administrator(): void
    {
        $target = User::factory()->create(['name' => 'Original Display']);
        $url = "/api/admin/users/{$target->id}/name";
        $this->patchJson($url, ['name' => 'Changed Display'])->assertUnauthorized();

        foreach ([['user_role' => 'user'], ['user_role' => 'admin', 'disabled_at' => now()]] as $attributes) {
            $actor = User::factory()->create($attributes);
            $this->actingAs($actor)->patchJson($url, ['name' => 'Changed Display'])->assertForbidden();
        }

        $this->assertSame('Original Display', $target->fresh()->name);
        $this->assertDatabaseMissing('auth_audit_log', ['event' => DirectoryAdminService::EVENT_NAME_CHANGED]);
    }

    public function test_name_edit_validates_input_and_does_not_audit_unchanged_values(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create(['name' => 'Original Display']);
        $url = "/api/admin/users/{$target->id}/name";

        foreach ([[], ['name' => '  '], ['name' => ['wrong type']], ['name' => str_repeat('N', 256)]] as $payload) {
            $this->actingAs($admin)->patchJson($url, $payload)->assertUnprocessable()->assertJsonValidationErrors('name');
        }
        $this->actingAs($admin)->patchJson($url, ['name' => 'Original Display'])->assertOk();
        $this->assertSame('Original Display', $target->fresh()->name);
        $this->assertDatabaseMissing('auth_audit_log', ['event' => DirectoryAdminService::EVENT_NAME_CHANGED]);
    }

    public function test_disabling_a_person_preserves_grants_and_revokes_oauth_credentials(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create(['user_role' => 'user', 'remember_token' => 'remember-me']);
        $clientId = $this->client();
        DB::table('oauth_client_grants')->insert([
            'subject' => $target->id,
            'oauth_client_id' => $clientId,
            'created_at' => now(),
            'updated_at' => now(),
        ]);
        $accessTokenId = $this->accessToken($target, $clientId);
        $refreshTokenId = $this->refreshToken($accessTokenId);
        $authorizationCodeId = $this->authorizationCode($target, $clientId);
        $this->actingAs($admin)
            ->postJson("/api/admin/users/{$target->id}/disable")
            ->assertOk()
            ->assertJsonPath('user.status', 'disabled');

        $target->refresh();
        $this->assertFalse($target->canLogin());
        $this->assertSame(1, $target->credential_version);
        $this->assertNull($target->remember_token);
        $this->assertDatabaseHas('oauth_client_grants', [
            'subject' => $target->id,
            'oauth_client_id' => $clientId,
        ]);
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $accessTokenId, 'revoked' => true]);
        $this->assertDatabaseHas('oauth_refresh_tokens', ['id' => $refreshTokenId, 'revoked' => true]);
        $this->assertDatabaseHas('oauth_auth_codes', ['id' => $authorizationCodeId, 'revoked' => true]);
        $this->assertDatabaseHas('auth_audit_log', [
            'user_id' => $target->id,
            'acting_user_id' => $admin->id,
            'event' => DirectoryAdminService::EVENT_USER_DISABLED,
        ]);
    }

    public function test_disabling_a_person_invalidates_sessions_without_assuming_a_session_backend(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create(['user_role' => 'user']);

        $this->actingAs($admin)
            ->postJson("/api/admin/users/{$target->id}/disable")
            ->assertOk();

        $this->actingAs($target->refresh())
            ->withSession([EnsureCredentialVersion::SESSION_KEY => 0])
            ->get('/')
            ->assertRedirect('/login');
        $this->assertGuest();
    }

    public function test_the_last_active_provider_admin_cannot_be_disabled(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);

        $this->actingAs($admin)
            ->postJson("/api/admin/users/{$admin->id}/disable")
            ->assertUnprocessable()
            ->assertJsonValidationErrors('user');

        $this->assertTrue($admin->refresh()->canLogin());
        $this->assertDatabaseMissing('auth_audit_log', [
            'user_id' => $admin->id,
            'event' => DirectoryAdminService::EVENT_USER_DISABLED,
        ]);
    }

    public function test_admin_can_reenable_a_legacy_disabled_person(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create(['user_role' => 'pending']);

        $this->recentlySignedIn($admin)
            ->postJson("/api/admin/users/{$target->id}/enable")
            ->assertOk()
            ->assertJsonPath('user.status', 'active');

        $target->refresh();
        $this->assertSame('user', $target->user_role);
        $this->assertTrue($target->canLogin());
        $this->assertDatabaseHas('auth_audit_log', [
            'user_id' => $target->id,
            'acting_user_id' => $admin->id,
            'event' => DirectoryAdminService::EVENT_USER_ENABLED,
        ]);
    }

    public function test_email_and_password_changes_take_effect_and_are_audited(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create([
            'user_role' => 'user',
            'email_verified_at' => now(),
            'password' => Hash::make('old-password-value'),
        ]);
        $clientId = $this->client();
        $accessTokenId = $this->accessToken($target, $clientId);

        $this->recentlySignedIn($admin)
            ->patchJson("/api/admin/users/{$target->id}/email", [
                'email' => 'changed@example.test',
            ])
            ->assertOk()
            ->assertJsonPath('user.email', 'changed@example.test');

        $this->recentlySignedIn($admin)
            ->putJson("/api/admin/users/{$target->id}/password", [
                'password' => 'replacement-password',
                'password_confirmation' => 'replacement-password',
            ])
            ->assertOk();

        $target->refresh();
        $this->assertSame('changed@example.test', $target->email);
        $this->assertNull($target->email_verified_at);
        $this->assertTrue(Hash::check('replacement-password', $target->password));
        $this->assertFalse(Hash::check('old-password-value', $target->password));
        $this->assertSame(2, $target->credential_version);
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $accessTokenId, 'revoked' => true]);
        $this->assertDatabaseHas('auth_audit_log', [
            'user_id' => $target->id,
            'acting_user_id' => $admin->id,
            'event' => DirectoryAdminService::EVENT_EMAIL_CHANGED,
        ]);
        $this->assertDatabaseHas('auth_audit_log', [
            'user_id' => $target->id,
            'acting_user_id' => $admin->id,
            'event' => DirectoryAdminService::EVENT_PASSWORD_RESET,
        ]);

        $this->recentlySignedIn($target->refresh())
            ->withSession([EnsureCredentialVersion::SESSION_KEY => 0])
            ->get('/')
            ->assertRedirect('/login');
        $this->assertGuest();
    }

    public function test_a_new_address_signs_the_person_out_everywhere_and_nobody_else(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create(['email' => 'person@example.test', 'user_role' => 'user', 'remember_token' => 'former-token']);
        $bystander = User::factory()->create(['user_role' => 'user']);
        $clientId = $this->client();
        $tokens = $refresh = $codes = [];
        foreach ([$target, $bystander] as $person) {
            $tokens[$person->id] = $this->accessToken($person, $clientId);
            $refresh[$person->id] = $this->refreshToken($tokens[$person->id]);
            $codes[$person->id] = $this->authorizationCode($person, $clientId);
            DB::table('sessions')->insert(['id' => 'session-'.$person->id, 'user_id' => $person->id, 'payload' => 'unused', 'last_activity' => time()]);
            DB::table('trusted_devices')->insert(['user_id' => $person->id, 'token_hash' => hash('sha256', 'device-'.$person->id), 'credential_version' => 0, 'expires_at' => now()->addDay()]);
        }

        $this->recentlySignedIn($admin)->patchJson("/api/admin/users/{$target->id}/email", ['email' => 'changed@example.test'])
            ->assertOk()->assertJsonPath('redirect', null);

        $this->assertSame(1, $target->fresh()->credential_version);
        $this->assertNull($target->fresh()->remember_token);
        $this->assertSame(0, $bystander->fresh()->credential_version);
        foreach ([[$target, true], [$bystander, false]] as [$person, $ended]) {
            $this->assertDatabaseHas('oauth_access_tokens', ['id' => $tokens[$person->id], 'revoked' => $ended]);
            $this->assertDatabaseHas('oauth_refresh_tokens', ['id' => $refresh[$person->id], 'revoked' => $ended]);
            $this->assertDatabaseHas('oauth_auth_codes', ['id' => $codes[$person->id], 'revoked' => $ended]);
            foreach (['sessions', 'trusted_devices'] as $table) {
                $this->assertSame($ended ? 0 : 1, DB::table($table)->where('user_id', $person->id)->count(), $table);
            }
        }
    }

    public function test_another_capitalization_of_the_address_signs_nobody_out(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create(['email' => 'person@example.test', 'user_role' => 'user']);
        $accessTokenId = $this->accessToken($target, $this->client());

        foreach (['Person@Example.test', 'Person@Example.test'] as $email) {
            $this->recentlySignedIn($admin)->patchJson("/api/admin/users/{$target->id}/email", ['email' => $email])->assertOk();
        }

        $this->assertSame('Person@Example.test', $target->fresh()->email);
        $this->assertSame(0, $target->fresh()->credential_version);
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $accessTokenId, 'revoked' => false]);
    }

    public function test_an_administrator_who_changes_their_own_address_signs_in_again(): void
    {
        $admin = User::factory()->create(['email' => 'admin@example.test', 'user_role' => 'admin']);

        $this->recentlySignedIn($admin)->patchJson("/api/admin/users/{$admin->id}/email", ['email' => 'changed@example.test'])
            ->assertOk()->assertJsonPath('redirect', route('auth-manager.login'));

        $this->assertGuest();
        $this->assertSame('changed@example.test', $admin->fresh()->email);
        $this->assertTrue($admin->fresh()->hasRole('admin'));
    }

    public function test_grant_management_is_audited_and_revocation_invalidates_tokens(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $target = User::factory()->create(['user_role' => 'user']);
        $clientId = $this->client();

        $this->recentlySignedIn($admin)
            ->putJson("/api/admin/users/{$target->id}/clients/{$clientId}")
            ->assertOk()
            ->assertJsonPath('user.client_ids.0', $clientId);

        $accessTokenId = $this->accessToken($target, $clientId);
        $refreshTokenId = $this->refreshToken($accessTokenId);
        $authorizationCodeId = $this->authorizationCode($target, $clientId);

        $this->recentlySignedIn($admin)
            ->deleteJson("/api/admin/users/{$target->id}/clients/{$clientId}")
            ->assertOk()
            ->assertJsonPath('user.client_ids', []);

        $this->assertDatabaseMissing('oauth_client_grants', [
            'subject' => $target->id,
            'oauth_client_id' => $clientId,
        ]);
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $accessTokenId, 'revoked' => true]);
        $this->assertDatabaseHas('oauth_refresh_tokens', ['id' => $refreshTokenId, 'revoked' => true]);
        $this->assertDatabaseHas('oauth_auth_codes', ['id' => $authorizationCodeId, 'revoked' => true]);
        $this->assertDatabaseHas('auth_audit_log', [
            'user_id' => $target->id,
            'acting_user_id' => $admin->id,
            'event' => DirectoryAdminService::EVENT_CLIENT_GRANTED,
        ]);
        $this->assertDatabaseHas('auth_audit_log', [
            'user_id' => $target->id,
            'acting_user_id' => $admin->id,
            'event' => DirectoryAdminService::EVENT_CLIENT_REVOKED,
        ]);
    }

    private function client(string $name = 'Example Application'): string
    {
        $id = (string) Str::uuid();
        DB::table('oauth_clients')->insert([
            'id' => $id,
            'name' => $name,
            'secret' => 'secret',
            'redirect_uris' => json_encode(['https://app.example.test/oauth/callback']),
            'grant_types' => json_encode(['authorization_code', 'refresh_token']),
            'revoked' => false,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        return $id;
    }

    private function accessToken(User $user, string $clientId): string
    {
        $id = Str::random(80);
        DB::table('oauth_access_tokens')->insert([
            'id' => $id,
            'user_id' => $user->id,
            'client_id' => $clientId,
            'name' => null,
            'scopes' => '[]',
            'revoked' => false,
            'created_at' => now(),
            'updated_at' => now(),
            'expires_at' => now()->addMinutes(5),
        ]);

        return $id;
    }

    private function authorizationCode(User $user, string $clientId): string
    {
        $id = Str::random(80);
        DB::table('oauth_auth_codes')->insert([
            'id' => $id,
            'user_id' => $user->id,
            'client_id' => $clientId,
            'scopes' => '[]',
            'revoked' => false,
            'expires_at' => now()->addMinutes(10),
        ]);

        return $id;
    }

    private function refreshToken(string $accessTokenId): string
    {
        $id = Str::random(80);
        DB::table('oauth_refresh_tokens')->insert([
            'id' => $id,
            'access_token_id' => $accessTokenId,
            'revoked' => false,
            'expires_at' => now()->addDay(),
        ]);

        return $id;
    }

    /** @return array<string, mixed> */
    private function newPerson(bool $enabled = true): array
    {
        return [
            'name' => 'New Person',
            'email' => 'new-person@example.test',
            'password' => 'long-temporary-password',
            'password_confirmation' => 'long-temporary-password',
            'enabled' => $enabled,
            'client_ids' => [],
        ];
    }
}
