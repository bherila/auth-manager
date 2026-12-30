<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Mail\AccessInvitationMail;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationAdmission;
use BWH\AuthManager\Models\ApplicationInviteAllowance;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\AccessLists\InviteAuthority;
use BWH\AuthManager\Services\AccessLists\InviteCodes;
use BWH\AuthManager\Services\AccessLists\LegacyAccessUpgrade;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Mail;
use Illuminate\Testing\TestResponse;
use Illuminate\Validation\ValidationException;
use Tests\Fixtures\SignsApplicationRequests;
use Tests\Fixtures\UsesDurableNonces;
use Tests\TestCase;

/** Links a person makes through an application to invite one other (docs/application-invitations.md, "Personal links"). */
class ApplicationInviteLinkTest extends TestCase
{
    use RefreshDatabase;
    use SignsApplicationRequests;
    use UsesDurableNonces;

    private const ISSUER = 'https://identity.example.test';

    private const LINKS = '/api/application-invite-links';

    private User $actor;

    private RegisteredApplication $application;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        $this->setUpNonceStore();
        $keyEntries = $this->setUpApplicationClients(['example-app' => 'Example Application', 'other-app' => 'Other Application']);
        config([
            'auth-manager.issuer' => self::ISSUER,
            'application-invitations.applications' => ['example-app', 'other-app'],
            // Never needed for links.
            'application-invitations.administration' => [],
            'application-invitations.keys_environment' => implode(',', $keyEntries),
            'application-invitations.nonce_connection' => 'delegated_nonce_test',
            'mail.default' => 'smtp',
        ]);
        Mail::fake();
        Http::preventStrayRequests();

        $this->actor = User::factory()->create(['user_role' => 'user']);
        $this->grant($this->actor, 'example-app');
        $this->grant($this->actor, 'other-app');
        app(LegacyAccessUpgrade::class)->run();
        $this->application = RegisteredApplication::query()->where('key', 'example-app')->sole();
        $this->application->forceFill(['default_invite_allowance' => 2, 'invitation_days' => 14, 'return_expired_invites' => true])->save();
        app(ApplicationAccessLists::class)->put($this->application, ApplicationAccessEntry::PRINCIPAL_ALL_USERS, ApplicationAccessEntry::EFFECT_ALLOW,
            ApplicationAccessEntry::SOURCE_ADMINISTRATOR, verb: ApplicationAccessEntry::VERB_INVITE);
    }

    protected function tearDown(): void
    {
        $this->tearDownApplicationClients();
        $this->tearDownNonceStore();
        parent::tearDown();
    }

    public function test_a_link_spends_one_invitation_and_shows_its_address_once(): void
    {
        $made = $this->make('{"payload":{"trip":"synthetic-7"}}')->assertCreated()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJsonPath('link.status', 'active')
            ->assertJsonPath('link.payload', ['trip' => 'synthetic-7']);

        $this->assertSame(1, $this->remaining());
        $this->assertStringEndsWith('/codes?code='.$made->json('code'), $made->json('url'));
        $stored = ApplicationInviteCode::query()->sole();
        $this->assertSame([true, 1, $this->actor->id], [$stored->personal, $stored->max_uses, $stored->owner]);
        $this->assertEqualsWithDelta(14, now()->diffInDays($stored->expires_at), 0.01);
        $this->assertStringNotContainsString(str_replace('-', '', $made->json('code')), json_encode([$stored->getAttributes(), AuthAuditLog::query()->get()]));
        $list = $this->send(self::LINKS.'/list', '{}')->assertOk()->assertJsonCount(1, 'links')->assertJsonPath('links.0.id', $stored->id);
        $this->assertStringNotContainsString($made->json('code'), $list->getContent());
        $this->assertDatabaseHas('auth_audit_log', ['event' => InviteCodes::EVENT_CREATED, 'acting_user_id' => $this->actor->id, 'auth_method' => 'invite_code']);
    }

    public function test_a_link_needs_what_an_email_invitation_needs(): void
    {
        $this->make()->assertCreated();
        $this->make()->assertCreated();
        $this->make()->assertForbidden()->assertJsonPath('error', 'invite_allowance_spent');
        app(ApplicationAccessLists::class)->put($this->application, ApplicationAccessEntry::PRINCIPAL_PERSON, ApplicationAccessEntry::EFFECT_DENY,
            ApplicationAccessEntry::SOURCE_ADMINISTRATOR, subject: $this->actor->id, verb: ApplicationAccessEntry::VERB_INVITE);
        $this->make()->assertForbidden()->assertJsonPath('error', 'invite_not_permitted');
        config(['application-invitations.applications' => ['other-app']]);
        $this->make()->assertForbidden()->assertJsonPath('error', 'application_not_enabled');
        $this->assertSame(2, ApplicationInviteCode::query()->count());
    }

    public function test_bad_payloads_and_too_many_links_are_refused_and_spend_nothing(): void
    {
        foreach (['{"payload":"text"}', '{"payload":[]}', '{"payload":[1]}', '{"payload":{"0":"a"}}', '{"max_uses":9}', json_encode(['payload' => ['x' => str_repeat('a', 2100)]])] as $body) {
            $this->make($body)->assertUnprocessable();
        }
        config(['application-invitations.per_actor_per_hour' => 1]);
        $this->make()->assertCreated();
        $this->make()->assertStatus(429)->assertJsonPath('limit', 'actor');
        $this->assertSame(1, $this->remaining());
    }

    public function test_someone_else_can_neither_see_nor_cancel_a_link(): void
    {
        $id = $this->make()->json('link.id');
        $other = User::factory()->create(['user_role' => 'user']);
        $this->grant($other, 'example-app');

        $this->send(self::LINKS.'/list', '{}', actor: $other)->assertOk()->assertJsonCount(0, 'links');
        $this->send(self::LINKS."/{$id}/revoke", '{}', actor: $other)->assertNotFound()->assertJsonPath('error', 'code_not_found');
        // The same person, through another application.
        $this->send(self::LINKS."/{$id}/revoke", '{}', 'other-app')->assertNotFound();
        $this->assertNull(ApplicationInviteCode::query()->sole()->revoked_at);
    }

    public function test_a_cancelled_link_gives_its_invitation_back_once_and_admits_nobody(): void
    {
        $made = $this->make();
        $this->cancel($made)->assertOk()->assertJsonPath('link.status', 'revoked');
        $this->cancel($made)->assertOk();
        $this->travel(15)->days();
        $this->artisan('auth-manager:return-expired-invites')->assertSuccessful();

        $this->assertSame(2, $this->remaining());
        $this->get($made->json('url'))->assertOk()->assertSee('can no longer be used')->assertDontSee('name="code"', false);
        $this->post('/codes', ['code' => $made->json('code'), 'email' => 'guest@example.test'])->assertSessionHasErrors('code');
        Mail::assertNothingSent();
    }

    public function test_an_unused_link_is_given_back_once_when_it_expires_even_if_cancelled_later(): void
    {
        $made = $this->make();
        $this->travel(15)->days();
        $this->artisan('auth-manager:return-expired-invites')->expectsOutput('Returned 1 expired invitations.')->assertSuccessful();
        $this->artisan('auth-manager:return-expired-invites')->expectsOutput('Returned 0 expired invitations.')->assertSuccessful();
        $this->cancel($made)->assertOk();

        $this->assertSame(2, $this->remaining());
    }

    public function test_the_first_person_to_accept_uses_the_link_and_the_second_is_refused(): void
    {
        $made = $this->make();
        $this->get($made->json('url'))->assertOk()->assertSee('Join Example Application')->assertDontSee('id="invite-code"', false);
        $first = $this->requestInvitation($made, 'first@example.test');
        $second = $this->requestInvitation($made, 'second@example.test');

        $this->createAccount($first, 'First Guest')->assertRedirect(route('auth-manager.invitations.accepted'));
        $this->post('/logout');
        $this->createAccount($second, 'Second Guest')->assertSessionHas('invitation_error');

        $guest = User::query()->where('email', 'first@example.test')->sole();
        $this->assertNotNull($guest->email_verified_at, 'The emailed link proved the address, with no code to type.');
        $this->assertSame($this->actor->id, (int) ApplicationAdmission::query()->where('subject', $guest->id)->sole()->invited_by);
        $this->assertDatabaseMissing('users', ['email' => 'second@example.test']);
        $this->send(self::LINKS.'/list', '{}')->assertJsonPath('links.0.status', 'used');

        // Used: neither cancelling nor expiry gives it back.
        $this->cancel($made)->assertOk()->assertJsonPath('link.status', 'used');
        $this->travel(15)->days();
        $this->artisan('auth-manager:return-expired-invites')->assertSuccessful();
        $this->assertSame(1, $this->remaining());
    }

    public function test_a_link_cancelled_during_sign_up_admits_nobody(): void
    {
        $made = $this->make();
        $invitation = $this->requestInvitation($made, 'guest@example.test');
        $this->cancel($made)->assertOk();

        $this->createAccount($invitation, 'Late Guest')->assertSessionHas('invitation_error');

        $this->assertDatabaseMissing('users', ['email' => 'guest@example.test']);
        $this->assertSame(2, $this->remaining());
    }

    public function test_an_owner_who_tries_their_own_link_by_email_does_not_use_it_up(): void
    {
        $made = $this->make();
        $invitation = $this->requestInvitation($made, (string) $this->actor->email);

        $this->actingAs($this->actor)->post($invitation.'/accept')->assertSessionMissing('invitation_error');

        $this->assertNotNull(AccessInvitation::query()->sole()->accepted_at);
        $this->assertSame(0, ApplicationInviteCode::query()->sole()->uses);
        $this->post('/logout');
        $this->createAccount($this->requestInvitation($made, 'guest@example.test'), 'Intended Guest')->assertRedirect(route('auth-manager.invitations.accepted'));
    }

    public function test_a_link_stops_working_during_sign_up_when_its_owner_is_disabled_or_gone(): void
    {
        $made = $this->make();
        $invitation = $this->requestInvitation($made, 'guest@example.test');
        $this->actor->forceFill(['disabled_at' => now()])->save();
        $this->createAccount($invitation, 'Late Guest')->assertSessionHas('invitation_error');
        $this->get($made->json('url'))->assertSee('can no longer be used');

        // A purged owner leaves the column empty, which for the application's own codes means anyone.
        ApplicationInviteCode::query()->sole()->forceFill(['owner' => null])->save();
        $this->createAccount($invitation, 'Late Guest')->assertSessionHas('invitation_error');
        $this->get($made->json('url'))->assertSee('can no longer be used');
        $this->assertDatabaseMissing('users', ['email' => 'guest@example.test']);
    }

    public function test_links_stop_when_the_operator_turns_the_applications_invitations_off(): void
    {
        $made = $this->make();
        $invitation = $this->requestInvitation($made, 'guest@example.test');
        config(['application-invitations.applications' => ['other-app']]);

        $this->createAccount($invitation, 'Late Guest')->assertSessionHas('invitation_error');
        $this->get($made->json('url'))->assertSee('can no longer be used');
        $this->actingAs(User::factory()->create(['user_role' => 'user']))->post('/codes', ['code' => $made->json('code')])->assertSessionHasErrors('code');
        $this->assertSame(0, ApplicationInviteCode::query()->sole()->uses);
        $this->assertDatabaseMissing('users', ['email' => 'guest@example.test']);

        // The application's own codes never depended on it.
        $own = ApplicationInviteCode::query()->sole()->replicate(['code_hash'])->forceFill(['code_hash' => str_repeat('0', 64), 'personal' => false, 'owner' => null]);
        $this->assertTrue(app(InviteAuthority::class)->ownerPermits($own, $this->application));
    }

    public function test_an_invitation_from_a_link_does_not_outlive_it(): void
    {
        $made = $this->make();
        $this->travel(11)->days();
        $this->requestInvitation($made, 'guest@example.test');

        Mail::assertSent(AccessInvitationMail::class, static fn (AccessInvitationMail $mail): bool => str_contains($mail->render(), '3 days'));

        // Nor when an administrator sends it again.
        $administrator = User::factory()->create(['user_role' => 'admin']);
        $sendAgain = fn () => app(AccessInvitationService::class)->resend(Request::create('/'), $administrator, AccessInvitation::query()->sole(), $this->application);
        $this->travel(1)->days();
        $sendAgain();
        $this->assertTrue(AccessInvitation::query()->sole()->expires_at->equalTo(ApplicationInviteCode::query()->sole()->expires_at));
        $this->travel(3)->days();
        $this->assertThrows($sendAgain, ValidationException::class);
    }

    public function test_someone_with_an_account_signs_in_and_joins_with_the_link(): void
    {
        $made = $this->make('{"payload":{"trip":"synthetic-7"}}');
        $member = User::factory()->create(['user_role' => 'user']);
        $this->get('/codes/sign-in?code='.$made->json('code'))->assertRedirect(route('auth-manager.login'))->assertSessionHas('url.intended', $made->json('url'));

        $this->actingAs($this->actor)->post('/codes', ['code' => $made->json('code')])->assertSessionHasNoErrors();
        $this->assertSame(0, ApplicationInviteCode::query()->sole()->uses, 'Opening your own link does not use it.');
        $this->actingAs($member)->post('/codes', ['code' => $made->json('code')])->assertRedirect($made->json('url'));
        $this->assertSame(1, ApplicationInviteCode::query()->sole()->uses);
        $this->actingAs($member)->get($made->json('url'))->assertOk()->assertDontSee('can no longer be used');

        // The application learns who used which link, also for someone who already had access.
        $this->withBasicAuth((string) $this->clients['example-app']->id, 'example-app-secret')
            ->getJson('/api/reconciliation/code-redemptions?subject='.$member->providerSubject())->assertOk()
            ->assertJsonCount(1, 'redemptions')
            ->assertJsonPath('redemptions.0.code_id', $made->json('link.id'))
            ->assertJsonPath('redemptions.0.payload', ['trip' => 'synthetic-7']);
    }

    public function test_a_room_of_guests_behind_one_address_can_use_links_while_guesses_stay_scarce(): void
    {
        $this->application->forceFill(['default_invite_allowance' => 40])->save();
        for ($i = 0; $i < 12; $i++) {
            $this->post('/codes', ['code' => $this->make()->json('code'), 'email' => "guest{$i}@example.test"])->assertSessionHasNoErrors();
        }
        for ($i = 0; $i < 5; $i++) {
            $this->post('/codes', ['code' => 'WRONG'.$i.'CODE', 'email' => 'guest@example.test'])->assertRedirect();
        }
        $this->post('/codes', ['code' => 'WRONG9CODE', 'email' => 'guest@example.test'])->assertTooManyRequests();

        $shared = $this->make()->json('code');
        for ($i = 0; $i < 20; $i++) {
            $this->post('/codes', ['code' => $shared, 'email' => "other{$i}@example.test"])->assertRedirect();
        }
        $this->post('/codes', ['code' => $shared, 'email' => 'last@example.test'])->assertTooManyRequests();
    }

    public function test_reserved_group_codes_refund_only_unused_places_once_even_after_a_partial_redemption(): void
    {
        config(['application-invitations.administration' => ['example-app']]);
        $this->application->forceFill(['default_invite_allowance' => 5, 'return_expired_invites' => false])->save();
        $body = ['reserve_invites' => true, 'label' => 'Outing', 'max_uses' => 4, 'expires_at' => now()->addDays(30)->toIso8601String()];
        $path = '/api/application-invite-codes';
        $made = $this->send($path, json_encode($body, JSON_THROW_ON_ERROR))->assertCreated()
            ->assertJsonPath('code.max_uses', 4)->assertJsonPath('code.uses', 0);
        $this->assertSame(1, $this->remaining());
        $this->send($path, json_encode($body, JSON_THROW_ON_ERROR))->assertForbidden()->assertJsonPath('error', 'invite_allowance_spent');
        $this->assertSame(1, $this->remaining());
        $this->assertDatabaseCount('application_invite_codes', 1);
        $this->send(self::LINKS.'/list', '{}')->assertJsonCount(0, 'links');
        $this->send($path.'/list', '{"reserve_invites":true}')->assertJsonCount(1, 'codes')->assertJsonMissingPath('codes.0.plaintext');
        $code = $made->json('plaintext');
        $this->actingAs($this->actor)->post('/codes', ['code' => $code])->assertSessionHasNoErrors();
        $guest = User::factory()->create(['user_role' => 'user']);
        $this->actingAs($guest)->post('/codes', ['code' => $code])->assertSessionHasNoErrors();
        $this->post('/codes', ['code' => $code])->assertSessionHasNoErrors();
        $this->assertSame(1, ApplicationInviteCode::query()->sole()->uses);
        $this->travel(31)->days();
        $this->artisan('auth-manager:return-expired-invites')->expectsOutput('Returned 3 expired invitations.')->assertSuccessful();
        $this->artisan('auth-manager:return-expired-invites')->expectsOutput('Returned 0 expired invitations.')->assertSuccessful();
        $this->send($path.'/'.$made->json('code.id').'/revoke', '{}')->assertOk();
        $this->assertSame(4, $this->remaining());
    }

    public function test_group_cancellation_returns_unused_places_and_rejects_a_pending_email_afterward(): void
    {
        config(['application-invitations.administration' => ['example-app']]);
        $body = ['reserve_invites' => true, 'label' => 'Study', 'max_uses' => 2, 'expires_at' => now()->addDay()->toIso8601String()];
        $path = '/api/application-invite-codes';
        $made = $this->send($path, json_encode($body, JSON_THROW_ON_ERROR))->assertCreated();
        $this->assertSame(0, $this->remaining());
        $pending = $this->requestInvitation($made, 'guest@example.test');
        $this->actingAs(User::factory()->create(['user_role' => 'user']))->post('/codes', ['code' => $made->json('plaintext')])->assertSessionHasNoErrors();
        $this->assertSame(1, ApplicationInviteCode::query()->sole()->uses);
        $this->send($path.'/'.$made->json('code.id').'/revoke', '{}')->assertOk();
        $this->send($path.'/'.$made->json('code.id').'/revoke', '{}')->assertOk();
        $this->assertSame(1, $this->remaining());
        $this->assertSame('revoked', ApplicationInviteCode::query()->sole()->unavailable());
        $this->post('/logout');
        $this->createAccount($pending, 'Late Guest')->assertSessionHas('invitation_error');
        $this->assertDatabaseMissing('users', ['email' => 'guest@example.test']);
    }

    public function test_a_full_group_cannot_be_used_again_and_has_nothing_to_return(): void
    {
        config(['application-invitations.administration' => ['example-app']]);
        $body = ['reserve_invites' => true, 'label' => 'Study', 'max_uses' => 2, 'expires_at' => now()->addDays(2)->toIso8601String()];
        $path = '/api/application-invite-codes';
        $made = $this->send($path, json_encode($body, JSON_THROW_ON_ERROR))->assertCreated();
        foreach (['first', 'second'] as $guest) {
            $this->createAccount($this->requestInvitation($made, $guest.'@example.test'), 'Guest')->assertRedirect(route('auth-manager.invitations.accepted'));
            $this->post('/logout');
        }
        $this->assertSame(2, ApplicationInviteCode::query()->sole()->uses);
        $this->actingAs(User::factory()->create(['user_role' => 'user']))->post('/codes', ['code' => $made->json('plaintext')])->assertSessionHasErrors();
        $this->send($path.'/'.$made->json('code.id').'/revoke', '{}')->assertOk();
        $this->assertSame(0, $this->remaining());
    }

    public function test_a_group_cannot_credit_an_expired_balance_or_reserve_without_invite_rules(): void
    {
        config(['application-invitations.administration' => ['example-app']]);
        $body = ['reserve_invites' => true, 'label' => 'Study', 'max_uses' => 2, 'expires_at' => now()->addDays(2)->toIso8601String()];
        $path = '/api/application-invite-codes';
        $made = $this->send($path, json_encode($body, JSON_THROW_ON_ERROR))->assertCreated();
        ApplicationInviteAllowance::query()->where('subject', $this->actor->id)->update(['expires_at' => now()->subMinute()]);
        $this->send($path.'/'.$made->json('code.id').'/revoke', '{}')->assertOk();
        $this->assertSame(0, $this->remaining());
        ApplicationAccessEntry::query()->where('verb', ApplicationAccessEntry::VERB_INVITE)->delete();
        $this->send($path, json_encode($body, JSON_THROW_ON_ERROR))->assertForbidden();
    }

    public function test_group_reservations_require_delegation_and_a_bounded_lifetime(): void
    {
        $body = ['reserve_invites' => true, 'label' => 'Study', 'max_uses' => 2, 'expires_at' => now()->addDay()->toIso8601String()];
        $path = '/api/application-invite-codes';
        $this->send($path, json_encode($body, JSON_THROW_ON_ERROR))->assertForbidden();
        config(['application-invitations.administration' => ['example-app']]);
        foreach ([['reserve_invites' => false], ['expires_at' => null], ['expires_at' => now()->addDays(91)->toIso8601String()], ['payload' => ['x' => 1]], ['code' => 'CHOSEN'], ['label' => null]] as $bad) {
            $this->send($path, json_encode($bad + $body, JSON_THROW_ON_ERROR))->assertUnprocessable();
        }
        $this->assertDatabaseCount('application_invite_codes', 0);
    }

    private function make(string $body = '{}'): TestResponse
    {
        return $this->send(self::LINKS, $body);
    }

    private function cancel(TestResponse $made): TestResponse
    {
        return $this->send(self::LINKS.'/'.$made->json('link.id').'/revoke', '{}');
    }

    /** The address in the email the link sent. */
    private function requestInvitation(TestResponse $made, string $email): string
    {
        $this->post('/codes', ['code' => $made->json('plaintext') ?? $made->json('code'), 'email' => $email])->assertRedirect($made->json('url'))->assertSessionHas('invite_code_sent');
        $link = '';
        Mail::assertSent(AccessInvitationMail::class, static function (AccessInvitationMail $mail) use ($email, &$link): bool {
            if (! $mail->hasTo($email)) {
                return false;
            }
            preg_match('#https?://[^"\s<]+/invitations/[A-Za-z0-9_-]{43}#', $mail->render(), $match);
            $link = $match[0] ?? '';

            return true;
        });
        $this->assertNotSame('', $link);

        return $link;
    }

    private function createAccount(string $invitation, string $name): TestResponse
    {
        return $this->post($invitation.'/accept', ['name' => $name, 'password' => 'synthetic-password-1', 'password_confirmation' => 'synthetic-password-1']);
    }

    private function remaining(): int
    {
        return (int) ApplicationInviteAllowance::query()->where('subject', $this->actor->id)->value('remaining');
    }
}
