<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Mail\EmailProofMail;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\IdentityTombstone;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\DirectoryAdminService;
use BWH\AuthManager\Services\EmailProof;
use BWH\AuthManager\Services\IdentityTombstonePurger;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use BWH\AuthManager\Services\Invitations\InvitationAddressVerification;
use BWH\AuthManager\Services\Mail\BrevoFeedback;
use BWH\AuthManager\Services\Mail\MailFeedback;
use BWH\AuthManager\Services\Mail\OutboundMail;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Sleep;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Mailer\Bridge\Brevo\Transport\BrevoApiTransport;
use Tests\Fixtures\SyntheticMailTransport;
use Tests\TestCase;

/**
 * docs/mail-delivery.md: every provider email a transport accepts is recorded by its Message-ID,
 * Brevo's feedback moves it to delivered, bounced or complained, and a bounce shows where someone
 * can act on it.
 */
final class MailDeliveryTest extends TestCase
{
    use RefreshDatabase;

    private const TOKEN = 'synthetic-webhook-token-0123456789abcdef';

    private SyntheticMailTransport $transport;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Cache::flush();
        Sleep::fake();
        $this->transport = new SyntheticMailTransport;
        Mail::extend('synthetic', fn (): SyntheticMailTransport => $this->transport);
        config([
            'mail.mailers.synthetic' => ['transport' => 'synthetic'],
            'mail.default' => 'synthetic',
            'services.brevo.webhook_token' => self::TOKEN,
            'auth-manager.sign_in.password_reset' => true,
        ]);
    }

    public function test_the_message_id_brevo_returns_is_recorded_for_an_invitation(): void
    {
        config(['services.brevo.dsn' => 'brevo+api://synthetic-key@default', 'mail.default' => 'brevo']);
        $client = new MockHttpClient(new MockResponse(json_encode(['messageId' => '<202612041200.Synthetic@smtp-relay.example.test>']), ['http_code' => 201]));
        Mail::mailer('brevo')->setSymfonyTransport(new BrevoApiTransport('synthetic-key', $client));

        $invitation = $this->registrationInvitation('Person@Example.test');

        $message = OutboundMailMessage::query()->sole();
        $this->assertSame(OutboundMailMessage::KIND_ACCESS_INVITATION, $message->kind);
        $this->assertSame('202612041200.synthetic@smtp-relay.example.test', $message->message_id);
        $this->assertSame($invitation->id, $message->access_invitation_id);
        $this->assertNull($message->user_id);
        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, $message->state);
        $this->assertSame(hash('sha256', 'person@example.test'), $message->recipient_hash);
        $this->assertStringNotContainsStringIgnoringCase('person@example.test', json_encode(DB::table('outbound_mail_messages')->get()));
        $this->assertSame($message->id, $invitation->latestMail->id);
    }

    public function test_every_send_path_records_its_message(): void
    {
        $admin = $this->administrator();
        $person = User::factory()->create(['email' => 'person@example.test', 'email_verified_at' => null]);

        $this->actingAs($admin)->postJson("/api/admin/users/{$person->id}/email-proof")->assertOk();
        $this->actingAs($admin)->postJson("/api/admin/users/{$person->id}/recovery")->assertOk();
        $this->app['auth']->forgetGuards();
        $this->travel(2)->minutes(); // past the broker's per-person throttle
        $this->post('/forgot-password', ['email' => 'person@example.test'])->assertRedirect();
        $invitation = $this->invitation('invited@example.test', registration: true);
        $this->assertSame(InvitationAddressVerification::SENT,
            app(InvitationAddressVerification::class)->send(Request::create('/'), $invitation, $invitation->token_hash, 'Example Application'));

        $messages = OutboundMailMessage::query()->orderBy('id')->get();
        $this->assertSame([
            [OutboundMailMessage::KIND_EMAIL_PROOF, $person->id, null, 'synthetic-1@relay.example.test'],
            [OutboundMailMessage::KIND_PASSWORD_RESET_CONFIRMATION, $person->id, null, 'synthetic-2@relay.example.test'],
            [OutboundMailMessage::KIND_PASSWORD_RESET_CONFIRMATION, $person->id, null, 'synthetic-3@relay.example.test'],
            [OutboundMailMessage::KIND_INVITATION_CODE, null, $invitation->id, 'synthetic-4@relay.example.test'],
        ], $messages->map(fn (OutboundMailMessage $message): array => [$message->kind, $message->user_id, $message->access_invitation_id, $message->message_id])->all());
    }

    public function test_a_send_the_transport_refuses_records_nothing(): void
    {
        $admin = $this->administrator();
        $person = User::factory()->create(['email_verified_at' => null]);
        $this->transport->refuse = true;

        $this->actingAs($admin)->postJson("/api/admin/users/{$person->id}/email-proof")->assertUnprocessable();

        $this->assertSame(0, OutboundMailMessage::query()->count());
    }

    public function test_the_endpoint_needs_the_shared_token_and_is_absent_without_one(): void
    {
        $this->sent();
        $event = $this->event('delivered', 1);

        $this->postJson('/api/mail-feedback/brevo', $event)->assertForbidden();
        $this->postJson('/api/mail-feedback/brevo?token=wrong-token', $event)->assertForbidden();
        $this->withToken('wrong-token')->postJson('/api/mail-feedback/brevo', $event)->assertForbidden();
        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, OutboundMailMessage::query()->sole()->state);

        $this->withToken(self::TOKEN)->postJson('/api/mail-feedback/brevo', $event)->assertOk()->assertJson(['status' => 'ok', 'applied' => 1]);
        $this->assertSame(OutboundMailMessage::STATE_DELIVERED, OutboundMailMessage::query()->sole()->state);
        $this->flushHeaders();
        $this->postJson('/api/mail-feedback/brevo?token='.self::TOKEN, $this->event('spam', 1))->assertOk();
        $this->assertSame(OutboundMailMessage::STATE_COMPLAINED, OutboundMailMessage::query()->sole()->state);

        config(['services.brevo.webhook_token' => '']);
        $this->postJson('/api/mail-feedback/brevo?token=', $event)->assertNotFound();
        config(['services.brevo.webhook_token' => null]);
        $this->postJson('/api/mail-feedback/brevo', $event)->assertNotFound();
    }

    /** @return iterable<string, array{0: string, 1: string|null, 2: string|null}> */
    public static function brevoEvents(): iterable
    {
        yield 'delivered' => ['delivered', OutboundMailMessage::STATE_DELIVERED, null];
        yield 'hard bounce' => ['hard_bounce', OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_HARD];
        yield 'hard bounce, camel case' => ['hardBounce', OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_HARD];
        yield 'invalid address' => ['invalid_email', OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_HARD];
        yield 'blocked' => ['blocked', OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_HARD];
        yield 'soft bounce' => ['soft_bounce', OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_SOFT];
        yield 'error' => ['error', OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_SOFT];
        yield 'spam' => ['spam', OutboundMailMessage::STATE_COMPLAINED, null];
        yield 'deferred' => ['deferred', null, null];
        yield 'request' => ['request', null, null];
        yield 'unsubscribed' => ['unsubscribed', null, null];
        yield 'opened' => ['opened', null, null];
        yield 'click' => ['click', null, null];
        yield 'a name Brevo adds later' => ['something_new', null, null];
    }

    #[DataProvider('brevoEvents')]
    public function test_brevo_events_map_to_delivery_states(string $event, ?string $state, ?string $bounceType): void
    {
        $this->sent();

        $this->feedback([$this->event($event, 1, '550 5.1.1 mailbox unavailable')])->assertOk()->assertJson(['applied' => $state === null ? 0 : 1]);

        $message = OutboundMailMessage::query()->sole();
        $this->assertSame($state ?? OutboundMailMessage::STATE_SENT_TO_PROVIDER, $message->state);
        $this->assertSame($bounceType, $message->bounce_type);
        $this->assertSame($state === OutboundMailMessage::STATE_BOUNCED ? '550 5.1.1 mailbox unavailable' : null, $message->bounce_reason);
    }

    public function test_a_late_delivered_never_hides_a_bounce_and_a_hard_bounce_outranks_a_soft_one(): void
    {
        $this->sent();
        $state = fn (): array => OutboundMailMessage::query()->sole()->only(['state', 'bounce_type', 'bounce_reason']);

        $this->feedback([$this->event('soft_bounce', 1, 'mailbox full')]);
        $this->feedback([$this->event('delivered', 1)]);
        $this->assertSame(['state' => 'bounced', 'bounce_type' => 'soft', 'bounce_reason' => 'mailbox full'], $state());

        $this->feedback([$this->event('hard_bounce', 1, 'no such user')]);
        $this->feedback([$this->event('soft_bounce', 1, 'mailbox full')]);
        $this->feedback([$this->event('delivered', 1)]);
        $this->assertSame(['state' => 'bounced', 'bounce_type' => 'hard', 'bounce_reason' => 'no such user'], $state());

        $this->feedback([$this->event('spam', 1)]);
        $this->feedback([$this->event('hard_bounce', 1)]);
        $this->assertSame(['state' => 'complained', 'bounce_type' => null, 'bounce_reason' => null], $state());
    }

    public function test_a_bounce_arriving_after_delivery_still_counts(): void
    {
        $this->sent();

        $this->feedback([$this->event('delivered', 1), $this->event('hard_bounce', 1)])->assertJson(['applied' => 2, 'ignored' => 0]);

        $this->assertSame(OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::query()->sole()->state);
    }

    public function test_events_for_unknown_messages_and_malformed_entries_are_acknowledged_and_ignored(): void
    {
        $this->sent();

        $this->feedback([
            $this->event('hard_bounce', 99),
            ['event' => 'hard_bounce'],
            ['event' => 'delivered', 'message-id' => str_repeat('x', 300)],
            ['no-event' => true],
            'not an event',
        ])->assertOk()->assertJson(['status' => 'ok', 'applied' => 0, 'ignored' => 3]);

        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, OutboundMailMessage::query()->sole()->state);
        $this->assertSame(0, AuthAuditLog::query()->where('event', MailFeedback::EVENT_BOUNCED)->count());
    }

    public function test_a_single_event_object_and_an_events_envelope_are_both_accepted(): void
    {
        $this->sent();
        $this->sent();

        $this->withToken(self::TOKEN)->postJson('/api/mail-feedback/brevo', $this->event('delivered', 1))->assertOk()->assertJson(['applied' => 1]);
        $this->withToken(self::TOKEN)->postJson('/api/mail-feedback/brevo', ['events' => [$this->event('delivered', 2)]])->assertOk()->assertJson(['applied' => 1]);

        $this->assertSame(0, OutboundMailMessage::query()->where('state', '!=', OutboundMailMessage::STATE_DELIVERED)->count());
    }

    public function test_replaying_an_event_changes_nothing_further(): void
    {
        $invitation = $this->invitation('invited@example.test');
        $this->sent($invitation);
        $this->travelTo(now()->subMinute());
        $this->feedback([$this->event('hard_bounce', 1, 'no such user')])->assertJson(['applied' => 1]);
        $this->travelBack();
        $first = OutboundMailMessage::query()->sole();

        $this->feedback([$this->event('hard_bounce', 1, 'no such user')])->assertOk()->assertJson(['applied' => 0, 'ignored' => 1]);

        $this->assertEquals($first->state_changed_at, OutboundMailMessage::query()->sole()->state_changed_at);
        $audit = AuthAuditLog::query()->where('event', MailFeedback::EVENT_BOUNCED)->sole();
        $this->assertSame(['invitation_id' => $invitation->id, 'application' => 'example-app', 'outbound_mail_id' => $first->id,
            'kind' => OutboundMailMessage::KIND_ACCESS_INVITATION, 'bounce_type' => 'hard'], $audit->metadata);
        $this->assertFalse($audit->succeeded);
        $this->assertNull($audit->email);
        $this->assertStringNotContainsString('invited@example.test', json_encode($audit->getAttributes()));
    }

    public function test_bounce_reasons_are_kept_as_sanitized_plain_text(): void
    {
        $this->assertNull(OutboundMailMessage::sanitizeReason(null));
        $this->assertNull(OutboundMailMessage::sanitizeReason(" \u{200B}\n\t\u{2028} "));
        $this->assertSame('550 rejected: <[address]> unknown', OutboundMailMessage::sanitizeReason("550\nrejected:\u{202E} <Person@Example.test>\u{0007} unknown"));
        $this->assertSame('<script>alert(1)</script>', OutboundMailMessage::sanitizeReason('<script>alert(1)</script>'));
        // Quoted local parts and domain literals are addresses too.
        $this->assertSame('550 [address] unknown', OutboundMailMessage::sanitizeReason('550 "person name"@example.test unknown'));
        $this->assertSame('550 <[address]> unknown', OutboundMailMessage::sanitizeReason('550 <person@[192.0.2.1]> unknown'));
        $this->assertSame('bad ? byte', OutboundMailMessage::sanitizeReason("bad \xFF byte"));
        $long = OutboundMailMessage::sanitizeReason(str_repeat('é', 600));
        $this->assertSame(OutboundMailMessage::REASON_MAX_LENGTH, mb_strlen((string) $long));

        $this->sent();
        $this->feedback([$this->event('hard_bounce', 1, "line one\r\nline two \u{2066}isolated\u{2069}")]);
        $this->assertSame('line one line two isolated', OutboundMailMessage::query()->sole()->bounce_reason);
    }

    public function test_a_hard_bounce_of_account_mail_flags_the_account_until_a_later_message_is_delivered(): void
    {
        $admin = $this->administrator();
        $person = User::factory()->create(['email' => 'person@example.test', 'email_verified_at' => null]);
        $this->actingAs($admin)->postJson("/api/admin/users/{$person->id}/email-proof")->assertOk();

        $this->feedback([$this->event('soft_bounce', 1)]);
        $this->assertNull($person->fresh()->email_bounced_at);

        $this->feedback([$this->event('hard_bounce', 1, 'no such user')]);
        $this->assertNotNull($person->fresh()->email_bounced_at);
        // One audit row per move: the soft bounce, then the hard one.
        $this->assertSame(2, AuthAuditLog::query()->where('event', MailFeedback::EVENT_BOUNCED)->where('user_id', $person->id)->count());
        $listed = collect($this->actingAs($admin)->getJson('/api/admin/users')->json('users'))->firstWhere('id', $person->id);
        $this->assertNotNull($listed['email_bounced_at']);
        $this->assertSame('no such user', $listed['email_bounce_reason']);

        // A second message, delivered: the address works after all.
        $this->travel(2)->minutes();
        $this->actingAs($admin)->postJson("/api/admin/users/{$person->id}/email-proof")->assertOk();
        $this->feedback([$this->event('delivered', 2)]);
        $this->assertNull($person->fresh()->email_bounced_at);
    }

    public function test_an_older_message_delivered_late_does_not_clear_a_newer_bounce(): void
    {
        $person = User::factory()->create(['email' => 'person@example.test']);
        $this->sent(user: $person, kind: OutboundMailMessage::KIND_PASSWORD_RESET_CONFIRMATION);
        $this->sent(user: $person, kind: OutboundMailMessage::KIND_PASSWORD_RESET_CONFIRMATION);

        $this->feedback([$this->event('hard_bounce', 2), $this->event('delivered', 1)]);

        $this->assertNotNull($person->fresh()->email_bounced_at);
    }

    public function test_an_older_message_bouncing_late_does_not_flag_an_address_a_newer_message_reached(): void
    {
        $person = User::factory()->create(['email' => 'person@example.test']);
        $this->sent(user: $person, kind: OutboundMailMessage::KIND_PASSWORD_RESET_CONFIRMATION);
        $this->sent(user: $person, kind: OutboundMailMessage::KIND_PASSWORD_RESET_CONFIRMATION);

        $this->feedback([$this->event('delivered', 2), $this->event('hard_bounce', 1)]);

        $this->assertNull($person->fresh()->email_bounced_at);
    }

    public function test_a_bounce_reported_after_the_person_proved_the_address_does_not_flag_it(): void
    {
        $person = User::factory()->create(['email' => 'person@example.test']);
        $this->sent(user: $person);

        // They sign in with an emailed code before the provider reports the earlier bounce.
        $this->travel(1)->minutes();
        app(EmailProof::class)->proveCurrentAddress($person);
        $this->travel(1)->minutes();
        $this->feedback([$this->event('hard_bounce', 1)]);
        $this->assertNull($person->fresh()->email_bounced_at);

        // A message sent after the proof that bounces is news, and flags it.
        $this->travel(1)->minutes();
        $this->sent(user: $person);
        $this->feedback([$this->event('hard_bounce', 2)]);
        $this->assertNotNull($person->fresh()->email_bounced_at);
    }

    public function test_a_bounce_for_an_address_the_account_has_left_does_not_flag_it_and_a_new_address_clears_the_flag(): void
    {
        $admin = $this->administrator();
        $person = User::factory()->create(['email' => 'person@example.test']);
        $this->sent(user: $person);
        $this->sent(user: $person);
        $this->feedback([$this->event('hard_bounce', 1)]);
        $this->assertNotNull($person->fresh()->email_bounced_at);

        $this->recentlySignedIn($admin)->patchJson("/api/admin/users/{$person->id}/email", ['email' => 'corrected@example.test'])->assertOk();
        $this->assertNull($person->fresh()->email_bounced_at);

        $this->feedback([$this->event('hard_bounce', 2)]);
        $this->assertNull($person->fresh()->email_bounced_at);
    }

    public function test_proving_the_address_clears_the_flag(): void
    {
        $person = User::factory()->create(['email' => 'person@example.test', 'email_verified_at' => null]);
        $this->sent(user: $person);
        $this->feedback([$this->event('hard_bounce', 1)]);

        app(EmailProof::class)->proveCurrentAddress($person->fresh());

        $this->assertNull($person->fresh()->email_bounced_at);
    }

    public function test_proving_an_already_verified_address_again_clears_the_flag_and_keeps_the_first_proof(): void
    {
        $verifiedAt = now()->subYear()->startOfSecond();
        $person = User::factory()->create(['email' => 'person@example.test', 'email_verified_at' => $verifiedAt]);
        $this->sent(user: $person, kind: OutboundMailMessage::KIND_PASSWORD_RESET_CONFIRMATION);
        $this->feedback([$this->event('hard_bounce', 1)]);
        $this->assertNotNull($person->fresh()->email_bounced_at);

        app(EmailProof::class)->proveCurrentAddress($person->fresh());

        $this->assertNull($person->fresh()->email_bounced_at);
        $this->assertTrue($verifiedAt->equalTo($person->fresh()->email_verified_at));
    }

    public function test_invitation_mail_never_flags_an_account_with_the_same_address(): void
    {
        $person = User::factory()->create(['email' => 'person@example.test']);
        $this->sent($this->invitation('person@example.test'));

        $this->feedback([$this->event('hard_bounce', 1)]);

        $this->assertNull($person->fresh()->email_bounced_at);
    }

    public function test_provider_administrators_see_bounced_mail_that_needs_attention_and_others_do_not(): void
    {
        $admin = $this->administrator();
        $person = User::factory()->create(['name' => 'Bounced Person', 'email' => 'person@example.test']);
        $invitation = $this->invitation('invited@example.test');
        $this->sent($invitation);
        $this->sent(user: $person);
        $this->feedback([$this->event('soft_bounce', 1, '<b>mailbox full</b>'), $this->event('hard_bounce', 2, 'no such user')]);

        $this->actingAs($admin)->get('/admin/users')->assertOk()
            ->assertSee('2 emails bounced and need attention.')->assertSee('/admin/mail-delivery');
        $this->actingAs($admin)->get('/')->assertOk()->assertSee('2 emails bounced and need attention.');
        $page = $this->actingAs($admin)->get('/admin/mail-delivery')->assertOk()
            ->assertSee('Bounced Person')->assertSee('/admin/users?subject='.$person->fresh()->providerSubject(), false)
            ->assertSee('Example Application')->assertSee("Invitation {$invitation->id}, sent by Example Inviter")
            ->assertSee('Soft bounce')->assertSee('&lt;b&gt;mailbox full&lt;/b&gt;', false)
            ->assertSee('/applications/example-app/access', false);
        $page->assertDontSee('invited@example.test')->assertDontSee('<b>mailbox full</b>', false);

        $member = User::factory()->create();
        $this->actingAs($member)->get('/')->assertOk()->assertDontSee('need attention');
        $this->actingAs($member)->get('/admin/mail-delivery')->assertForbidden();
    }

    public function test_attention_clears_itself_when_the_invitation_is_sent_again_revoked_or_old(): void
    {
        $admin = $this->administrator();
        $invitation = $this->invitation('invited@example.test');
        $this->sent($invitation);
        $this->feedback([$this->event('hard_bounce', 1)]);
        $this->actingAs($admin)->get('/admin/users')->assertSee('1 email bounced and needs attention.');

        // Sent again: the new message is the invitation's latest, and nothing is known about it yet.
        $this->sent($invitation);
        $this->actingAs($admin)->get('/admin/users')->assertDontSee('needs attention');

        $this->feedback([$this->event('hard_bounce', 2)]);
        $this->actingAs($admin)->get('/admin/users')->assertSee('needs attention');
        $invitation->forceFill(['revoked_at' => now()])->save();
        $this->actingAs($admin)->get('/admin/users')->assertDontSee('needs attention');

        $invitation->forceFill(['revoked_at' => null])->save();
        $this->travel(15)->days();
        $this->actingAs($admin)->get('/admin/users')->assertDontSee('needs attention');
    }

    public function test_invitations_nobody_here_can_resend_are_not_raised(): void
    {
        $admin = $this->administrator();
        $this->sent($this->invitation('signed-up@example.test', registration: true));
        $this->feedback([$this->event('hard_bounce', 1)]);

        $this->actingAs($admin)->get('/admin/users')->assertOk()->assertDontSee('need attention');
    }

    public function test_deleting_an_identity_removes_its_delivery_records_and_purging_removes_the_rest(): void
    {
        $admin = $this->administrator();
        $person = User::factory()->create(['email' => 'person@example.test']);
        $other = User::factory()->create(['email' => 'other@example.test']);
        $this->sent(user: $person);
        $this->sent($this->invitation('person@example.test'));
        $this->sent(user: $other);

        $tombstone = app(DirectoryAdminService::class)->tombstone(Request::create('/'), $admin, $person);
        $this->assertSame(0, OutboundMailMessage::query()->where('user_id', $person->id)->count());
        $this->assertSame(2, OutboundMailMessage::query()->count());

        $tombstone->forceFill(['purge_after' => now()->subMinute()])->save();
        app(IdentityTombstonePurger::class)->purgeEligible();

        $this->assertSame([$other->id], OutboundMailMessage::query()->pluck('user_id')->all());
        $this->assertInstanceOf(IdentityTombstone::class, $tombstone->fresh());
    }

    public function test_the_feedback_mapping_is_documented(): void
    {
        $doc = (string) file_get_contents(base_path('docs/mail-delivery.md'));
        foreach (['delivered', 'hardBounce', 'softBounce', 'blocked', 'invalid_email', 'error', 'spam', 'deferred', 'BREVO_WEBHOOK_TOKEN', '/api/mail-feedback/brevo'] as $term) {
            $this->assertStringContainsString($term, $doc);
        }
        $this->assertSame([OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_HARD], BrevoFeedback::map('hardBounce'));
    }

    private function administrator(): User
    {
        return User::factory()->create(['user_role' => 'admin', 'email' => 'admin@example.test']);
    }

    /** One recorded message, sent through the synthetic transport, as a send path would. */
    private function sent(?AccessInvitation $invitation = null, ?User $user = null, ?string $kind = null): void
    {
        $address = $invitation?->email ?? $user?->email ?? 'someone@example.test';
        $kind ??= $invitation !== null ? OutboundMailMessage::KIND_ACCESS_INVITATION : OutboundMailMessage::KIND_EMAIL_PROOF;
        app(OutboundMail::class)->send($kind, $address, new EmailProofMail('https://identity.example.test/email/confirm', 7), $invitation, $user);
    }

    private function invitation(string $email, bool $registration = false): AccessInvitation
    {
        RegisteredApplication::query()->firstOrCreate(['key' => 'example-app'], ['name' => 'Example Application', 'launch_url' => 'https://app.example.test', 'enabled' => true]);
        $inviter = $registration ? null : User::query()->firstOrCreate(['email' => 'inviter@example.test'], ['name' => 'Example Inviter', 'password' => 'synthetic-password-example', 'user_role' => 'user']);

        return AccessInvitation::query()->create([
            'application' => 'example-app',
            'email' => $email,
            'email_normalized' => AccessInvitation::normalizeEmail($email),
            'token_hash' => AccessInvitation::hashToken(Str::random(43)),
            'inviter_id' => $inviter?->id,
            'inviter_credential_version' => 0,
            'registration' => $registration,
            'access' => ['application_admin' => false, 'workspaces' => []],
            'expires_at' => now()->addDays(7),
        ]);
    }

    private function registrationInvitation(string $email): AccessInvitation
    {
        $application = RegisteredApplication::query()->create(['key' => 'example-app', 'name' => 'Example Application', 'launch_url' => 'https://app.example.test', 'enabled' => true]);

        return app(AccessInvitationService::class)->createForRegistration(Request::create('/'), $application, $email)->invitation;
    }

    /** A Brevo transactional event about the n-th message the synthetic transport sent. */
    private function event(string $name, int $message, ?string $reason = null): array
    {
        return array_filter([
            'event' => $name,
            'email' => 'person@example.test',
            'id' => 1,
            'message-id' => sprintf('<Synthetic-%d@relay.example.test>', $message),
            'ts_event' => now()->timestamp,
            'reason' => $reason,
        ], fn (mixed $value): bool => $value !== null);
    }

    private function feedback(array $events): TestResponse
    {
        return $this->withToken(self::TOKEN)->postJson('/api/mail-feedback/brevo', $events);
    }
}
