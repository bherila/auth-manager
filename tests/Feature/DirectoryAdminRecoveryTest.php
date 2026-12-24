<?php

namespace Tests\Feature;

use BWH\Auth\Mail\PasswordResetConfirmationMail;
use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\PasskeyCredential;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Mail\EmailProofMail;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\DirectoryAdminService;
use BWH\AuthManager\Services\EmailProof;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Tests\TestCase;

/**
 * Directory administration helps someone back in: it removes passkeys a person lost or no longer
 * trusts, mails them a password reset link, and opens one person by the subject applications know
 * them by.
 */
final class DirectoryAdminRecoveryTest extends TestCase
{
    use RefreshDatabase;
    use RequiresFederatedSignIn;

    protected function setUp(): void
    {
        parent::setUp();
        Mail::fake();
    }

    public function test_the_directory_names_each_person_by_subject_and_counts_their_passkeys(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create();
        $this->passkeys($person, 2);

        $response = $this->actingAs($admin)->getJson('/api/admin/users')->assertOk();
        $users = collect($response->json('users'))->keyBy('id');

        $this->assertSame($person->fresh()->providerSubject(), $users->get($person->id)['subject']);
        $this->assertSame(2, $users->get($person->id)['passkey_count']);
        $this->assertSame(0, $users->get($admin->id)['passkey_count']);
        $this->assertFalse($response->json('password_reset_available'));

        config(['auth-manager.sign_in.password_reset' => true]);
        $this->getJson('/api/admin/users')->assertJsonPath('password_reset_available', true);
    }

    public function test_removing_passkeys_needs_recent_proof_and_ends_every_session(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create(['credential_version' => 4]);
        $this->passkeys($person, 2);
        DB::table('sessions')->insert(['id' => 'synthetic-session', 'user_id' => $person->id, 'payload' => '', 'last_activity' => now()->timestamp]);

        $this->actingAs($admin)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $admin->credential_version])
            ->deleteJson($this->passkeysUrl($person), ['expected_revision' => $this->revision($person)])
            ->assertForbidden();
        $this->assertSame(2, $this->passkeyCount($person));

        $this->confirmed($admin)
            ->deleteJson($this->passkeysUrl($person), ['expected_revision' => $this->revision($person)])
            ->assertOk()
            ->assertJsonPath('user.passkey_count', 0);

        $this->assertSame(0, $this->passkeyCount($person));
        $this->assertSame(5, (int) $person->fresh()->credential_version);
        $this->assertSame(0, DB::table('sessions')->where('user_id', $person->id)->count());
        $audit = AuthAuditLog::query()->where('event', DirectoryAdminService::EVENT_PASSKEYS_REMOVED)->sole();
        $this->assertSame($person->id, (int) $audit->user_id);
        $this->assertSame($admin->id, (int) $audit->acting_user_id);
        $this->assertSame(['passkeys_removed' => 2], $audit->metadata);
    }

    public function test_removing_passkeys_from_someone_who_has_none_changes_nothing(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create(['credential_version' => 4]);

        $this->confirmed($admin)
            ->deleteJson($this->passkeysUrl($person), ['expected_revision' => $this->revision($person)])
            ->assertOk();

        $this->assertSame(4, (int) $person->fresh()->credential_version);
        $this->assertSame(0, AuthAuditLog::query()->where('event', DirectoryAdminService::EVENT_PASSKEYS_REMOVED)->count());
    }

    public function test_an_administrator_manages_their_own_passkeys_from_account_settings(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        User::factory()->create(['user_role' => 'admin']);
        $this->passkeys($admin, 1);

        $this->confirmed($admin)
            ->deleteJson($this->passkeysUrl($admin), ['expected_revision' => $this->revision($admin)])
            ->assertUnprocessable();

        $this->assertSame(1, $this->passkeyCount($admin));
    }

    public function test_a_stale_revision_removes_no_passkeys(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create();
        $this->passkeys($person, 1);
        $revision = $this->revision($person);
        $person->forceFill(['email' => 'changed@example.test'])->save();

        $this->confirmed($admin)
            ->deleteJson($this->passkeysUrl($person), ['expected_revision' => $revision])
            ->assertConflict();

        $this->assertSame(1, $this->passkeyCount($person));
    }

    public function test_a_recovery_link_is_mailed_only_where_self_service_reset_is_on(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create(['email' => 'person@example.test']);

        $this->actingAs($admin)->postJson($this->recoveryUrl($person))->assertUnprocessable();
        Mail::assertNothingSent();

        config(['auth-manager.sign_in.password_reset' => true]);
        $this->postJson($this->recoveryUrl($person))->assertOk();

        Mail::assertSent(PasswordResetConfirmationMail::class, fn (PasswordResetConfirmationMail $mail): bool => $mail->hasTo('person@example.test')
            && str_contains($mail->resetUrl, rawurlencode('person@example.test')));
        $this->assertSame(1, DB::table('password_reset_tokens')->where('email', 'person@example.test')->count());
        $audit = AuthAuditLog::query()->where('event', DirectoryAdminService::EVENT_RECOVERY_SENT)->sole();
        $this->assertSame($person->id, (int) $audit->user_id);
        $this->assertSame($admin->id, (int) $audit->acting_user_id);

        $this->postJson($this->recoveryUrl($person))->assertUnprocessable();
        Mail::assertSentCount(1);
    }

    public function test_a_disabled_person_gets_no_recovery_link(): void
    {
        config(['auth-manager.sign_in.password_reset' => true]);
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create(['disabled_at' => now()]);

        $this->actingAs($admin)->postJson($this->recoveryUrl($person))->assertUnprocessable();

        Mail::assertNothingSent();
        $this->assertSame(0, AuthAuditLog::query()->where('event', DirectoryAdminService::EVENT_RECOVERY_SENT)->count());
    }

    public function test_only_a_provider_administrator_can_use_either_action(): void
    {
        config(['auth-manager.sign_in.password_reset' => true]);
        $user = User::factory()->create();
        $person = User::factory()->create();
        $this->passkeys($person, 1);

        $this->actingAs($user)->deleteJson($this->passkeysUrl($person))->assertForbidden();
        $this->actingAs($user)->postJson($this->recoveryUrl($person))->assertForbidden();

        $this->assertSame(1, $this->passkeyCount($person));
        Mail::assertNothingSent();
    }

    public function test_an_unconfirmed_address_can_be_sent_a_confirmation_link_once_a_minute(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create(['email' => 'person@example.test', 'email_verified_at' => null]);

        $this->actingAs($admin)->getJson("/api/admin/users/{$person->id}")->assertJsonPath('user.email_verified', false);
        $this->postJson($this->emailProofUrl($person))->assertOk()->assertJsonPath('user.email_verified', false);

        Mail::assertSent(EmailProofMail::class, fn (EmailProofMail $mail): bool => $mail->hasTo('person@example.test'));
        $audit = AuthAuditLog::query()->where('event', DirectoryAdminService::EVENT_EMAIL_PROOF_SENT)->sole();
        $this->assertSame($person->id, (int) $audit->user_id);
        $this->assertSame($admin->id, (int) $audit->acting_user_id);

        $this->postJson($this->emailProofUrl($person))->assertUnprocessable();
        Mail::assertSentCount(1);

        $this->travel(61)->seconds();
        $this->postJson($this->emailProofUrl($person))->assertOk();
        Mail::assertSentCount(2);
    }

    public function test_no_confirmation_link_goes_to_a_confirmed_address_or_a_disabled_person(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $confirmed = User::factory()->create(['email_verified_at' => now()]);
        $disabled = User::factory()->create(['email_verified_at' => null, 'disabled_at' => now()]);

        $this->actingAs($admin)->getJson("/api/admin/users/{$confirmed->id}")->assertJsonPath('user.email_verified', true);
        $this->postJson($this->emailProofUrl($confirmed))->assertUnprocessable();
        $this->postJson($this->emailProofUrl($disabled))->assertUnprocessable();

        Mail::assertNothingSent();
        $this->assertSame(0, AuthAuditLog::query()->where('event', DirectoryAdminService::EVENT_EMAIL_PROOF_SENT)->count());
    }

    public function test_only_a_provider_administrator_can_send_a_confirmation_link(): void
    {
        $user = User::factory()->create();
        $person = User::factory()->create(['email_verified_at' => null]);

        $this->actingAs($user)->postJson($this->emailProofUrl($person))->assertForbidden();

        Mail::assertNothingSent();
    }

    private function emailProofUrl(User $user): string
    {
        return "/api/admin/users/{$user->id}/email-proof";
    }

    private function passkeys(User $user, int $count): void
    {
        for ($index = 1; $index <= $count; $index++) {
            PasskeyCredential::query()->create([
                'user_id' => $user->getKey(),
                'credential_id' => "synthetic-credential-{$user->id}-{$index}",
                'public_key' => 'synthetic',
                'counter' => 0,
            ]);
        }
    }

    private function passkeyCount(User $user): int
    {
        return PasskeyCredential::query()->where('user_id', $user->getKey())->count();
    }

    private function revision(User $user): string
    {
        return app(ProviderAdministrators::class)->revision($user->fresh());
    }

    private function passkeysUrl(User $user): string
    {
        return "/api/admin/users/{$user->id}/passkeys";
    }

    private function recoveryUrl(User $user): string
    {
        return "/api/admin/users/{$user->id}/recovery";
    }

    private function confirmed(User $admin): static
    {
        return $this->actingAs($admin)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $admin->credential_version,
            ProviderAdministrators::CONFIRMATION_KEY => ['user_id' => (string) $admin->id,
                'credential_version' => (int) $admin->credential_version, 'authenticated_at' => now()->timestamp],
        ]);
    }

    public function test_an_account_that_must_sign_in_through_an_organization_gets_no_local_password_or_reset_link(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create(['email' => 'member@staff.example.test']);
        $this->requireFederation($person);
        $password = $person->password;

        $this->confirmed($admin)->postJson($this->recoveryUrl($person))->assertUnprocessable();
        $this->confirmed($admin)->putJson("/api/admin/users/{$person->id}/password", [
            'password' => 'a-new-password-example', 'password_confirmation' => 'a-new-password-example',
        ])->assertUnprocessable()->assertJsonValidationErrors('password');

        $this->assertSame($password, $person->refresh()->password);
        Mail::assertNothingSent();
    }

    public function test_an_administrator_marks_an_address_confirmed(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->unverified()->create(['credential_version' => 4]);
        $person->forceFill(['email_bounced_at' => now()->subDay()])->save();

        $this->confirmed($admin)->putJson($this->confirmationUrl($person), ['confirmed' => true, 'expected_revision' => $this->revision($person)])
            ->assertOk()->assertJsonPath('user.email_verified', true);

        $person->refresh();
        $this->assertNotNull($person->email_verified_at);
        // Nothing arrived there, so the bounce still stands and no mail counts as delivered.
        $this->assertNotNull($person->email_bounced_at);
        $this->assertNull($person->email_proven_at);
        $this->assertSame(4, (int) $person->credential_version);
        $audit = AuthAuditLog::query()->where('event', DirectoryAdminService::EVENT_EMAIL_CONFIRMED)->sole();
        $this->assertSame([$person->id, $admin->id], [(int) $audit->user_id, (int) $audit->acting_user_id]);

        // Again changes nothing, and keeps the first time.
        $this->confirmed($admin)->putJson($this->confirmationUrl($person), ['confirmed' => true, 'expected_revision' => $this->revision($person)])->assertOk();
        $this->assertSame(1, AuthAuditLog::query()->where('event', DirectoryAdminService::EVENT_EMAIL_CONFIRMED)->count());
    }

    public function test_a_confirmation_already_under_way_does_not_undo_an_administrators_request_for_a_new_one(): void
    {
        $person = User::factory()->unverified()->create();
        $proof = app(EmailProof::class);
        $underWay = User::query()->findOrFail($person->id);
        $proof->proveCurrentAddress($person);
        $this->assertTrue($proof->requireAgain($person));

        $proof->proveCurrentAddress($underWay);
        $this->assertNull($person->refresh()->email_verified_at);

        $proof->proveCurrentAddress($person);
        $this->assertNotNull($person->refresh()->email_verified_at);
    }

    public function test_an_administrator_requires_confirmation_again_and_links_already_mailed_stop_working(): void
    {
        $this->freezeTime();
        $this->withoutVite();
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->unverified()->create(['credential_version' => 4]);
        $old = app(EmailProof::class)->link($person);
        app(EmailProof::class)->proveCurrentAddress($person);
        $this->travel(1)->minutes();

        $this->confirmed($admin)->putJson($this->confirmationUrl($person), ['confirmed' => false, 'expected_revision' => $this->revision($person)])
            ->assertOk()->assertJsonPath('user.email_verified', false);

        $this->assertNull($person->refresh()->email_verified_at);
        $this->assertSame(4, (int) $person->credential_version);
        $this->assertSame($admin->id, (int) AuthAuditLog::query()->where('event', DirectoryAdminService::EVENT_EMAIL_CONFIRMATION_REQUIRED)->sole()->acting_user_id);
        // Kept with the account, not in a cache that can be cleared while the link could still open.
        Cache::flush();
        $this->post($old)->assertForbidden();
        $this->assertNull($person->refresh()->email_verified_at);
        $this->post(app(EmailProof::class)->link($person))->assertStatus(303);
        $this->assertNotNull($person->refresh()->email_verified_at);
    }

    public function test_changing_a_confirmation_needs_a_recent_administrator_sign_in_and_the_address_they_saw(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->unverified()->create();
        $input = ['confirmed' => true, 'expected_revision' => $this->revision($person)];

        $this->actingAs(User::factory()->create())->putJson($this->confirmationUrl($person), $input)->assertForbidden();
        $this->actingAs($admin)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $admin->credential_version])
            ->putJson($this->confirmationUrl($person), $input)->assertForbidden()->assertJsonPath('error', 'fresh_sign_in_required');
        $this->confirmed($admin)->putJson($this->confirmationUrl($person), ['confirmed' => true])->assertJsonValidationErrors('expected_revision');
        $person->forceFill(['email' => 'moved@example.test'])->save();
        $this->confirmed($admin)->putJson($this->confirmationUrl($person), $input)->assertConflict();

        $this->assertNull($person->refresh()->email_verified_at);
    }

    private function confirmationUrl(User $user): string
    {
        return "/api/admin/users/{$user->id}/email-confirmation";
    }
}
