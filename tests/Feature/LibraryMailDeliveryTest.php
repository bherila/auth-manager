<?php

namespace Tests\Feature;

use BWH\Auth\Events\AuthMailSent;
use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\AuthManager\Mail\EmailProofMail;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Mail\MailFeedback;
use BWH\AuthManager\Services\Mail\RecordAuthMailSent;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Mail\SentMessage;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Fixtures\SyntheticMailTransport;
use Tests\TestCase;

/**
 * docs/mail-delivery.md: the mail the shared sign-in library sends itself, reported by its
 * AuthMailSent event, is recorded like the provider's own mail, and Brevo's feedback updates it.
 */
final class LibraryMailDeliveryTest extends TestCase
{
    use RefreshDatabase;

    private const TOKEN = 'synthetic-webhook-token-0123456789abcdef';

    private SyntheticMailTransport $transport;

    protected function setUp(): void
    {
        parent::setUp();
        Cache::flush();
        $this->transport = new SyntheticMailTransport;
        Mail::extend('synthetic', fn (): SyntheticMailTransport => $this->transport);
        config([
            'mail.mailers.synthetic' => ['transport' => 'synthetic'],
            'mail.default' => 'synthetic',
            'services.brevo.webhook_token' => self::TOKEN,
            'auth-manager.sign_in.code_only' => true,
        ]);
    }

    /** @return iterable<string, array{string}> */
    public static function libraryKinds(): iterable
    {
        foreach (AuthMailSent::KINDS as $kind) {
            yield $kind => [$kind];
        }
    }

    #[DataProvider('libraryKinds')]
    public function test_each_kind_the_library_reports_is_recorded_and_feedback_updates_it(string $kind): void
    {
        $person = User::factory()->create(['email' => 'Person@Example.test']);

        $this->libraryMail($kind, $person);
        $this->libraryMail($kind, $person);

        $messages = OutboundMailMessage::query()->orderBy('id')->get();
        $this->assertCount(2, $messages);
        $first = $messages[0];
        $this->assertSame($kind, $first->kind);
        $this->assertSame($person->id, $first->user_id);
        $this->assertNull($first->access_invitation_id);
        $this->assertSame('synthetic-1@relay.example.test', $first->message_id);
        $this->assertSame(hash('sha256', 'person@example.test'), $first->recipient_hash);
        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, $first->state);
        $this->assertStringNotContainsStringIgnoringCase('person@example.test', json_encode(DB::table('outbound_mail_messages')->get()));

        $this->feedback([$this->event('delivered', 1), $this->event('hardBounce', 2, 'Mailbox does not exist')])
            ->assertOk()->assertJson(['applied' => 2, 'ignored' => 0]);

        $this->assertSame(OutboundMailMessage::STATE_DELIVERED, $first->fresh()->state);
        $second = $messages[1]->fresh();
        $this->assertSame(OutboundMailMessage::STATE_BOUNCED, $second->state);
        $this->assertSame(OutboundMailMessage::BOUNCE_HARD, $second->bounce_type);
        $this->assertSame('Mailbox does not exist', $second->bounce_reason);
        // Mail to the account's own address: a hard bounce flags the account, and is audited by id.
        $this->assertNotNull($person->fresh()->email_bounced_at);
        $audit = AuthAuditLog::query()->where('event', MailFeedback::EVENT_BOUNCED)->sole();
        $this->assertSame($person->id, (int) $audit->user_id);
        $this->assertSame($kind, $audit->metadata['kind'] ?? null);
    }

    public function test_an_emailed_sign_in_code_is_recorded_with_the_transport_s_id_and_no_secret(): void
    {
        $person = User::factory()->create(['email' => 'person@example.test']);

        $token = $this->postJson('/login/email-code', ['email' => 'person@example.test'])->assertOk()->json('attempt_token');

        $message = OutboundMailMessage::query()->sole();
        $this->assertSame(OutboundMailMessage::KIND_SIGN_IN_CODE, $message->kind);
        $this->assertSame($person->id, $message->user_id);
        $this->assertSame(['<Synthetic-1@relay.example.test>'], $this->transport->messageIds);
        $this->assertSame('synthetic-1@relay.example.test', $message->message_id);

        $attempt = TwoFactorAttempt::query()->where('token', TwoFactorAttempt::tokenIndex($token))->sole();
        $stored = json_encode(DB::table('outbound_mail_messages')->get());
        foreach (['person@example.test', (string) $token, (string) $attempt->getAttribute('code')] as $secret) {
            $this->assertStringNotContainsString($secret, (string) $stored);
        }

        $this->feedback([$this->event('hard_bounce', 1)])->assertOk()->assertJson(['applied' => 1]);
        $this->assertSame(OutboundMailMessage::STATE_BOUNCED, $message->fresh()->state);
        $this->assertNotNull($person->fresh()->email_bounced_at);
    }

    public function test_a_failing_recorder_does_not_break_the_sign_in_that_sent_the_code(): void
    {
        Exceptions::fake();
        User::factory()->create(['email' => 'person@example.test']);
        Schema::drop('outbound_mail_messages');

        $token = $this->postJson('/login/email-code', ['email' => 'person@example.test'])->assertOk()->json('attempt_token');

        $this->assertCount(1, $this->transport->messageIds);
        $this->assertTrue(TwoFactorAttempt::query()->where('token', TwoFactorAttempt::tokenIndex($token))->exists());
        Exceptions::assertReported(QueryException::class);

        // The listener itself swallows the failure, whatever the library would do with it.
        $person = User::query()->sole();
        app(RecordAuthMailSent::class)->handle(new AuthMailSent(AuthMailSent::SIGN_IN_CODE, $person->id, null, 'synthetic-2@relay.example.test'));
        Exceptions::assertReportedCount(2);
    }

    public function test_unknown_kinds_and_accounts_are_not_recorded(): void
    {
        $person = User::factory()->create(['email' => 'person@example.test']);

        event(new AuthMailSent('a_kind_added_later', $person->id, null, 'synthetic-1@relay.example.test'));
        event(new AuthMailSent(AuthMailSent::SIGN_IN_CODE, null, null, 'synthetic-2@relay.example.test'));
        event(new AuthMailSent(AuthMailSent::SIGN_IN_CODE, $person->id + 1000, null, 'synthetic-3@relay.example.test'));

        $this->assertSame(0, OutboundMailMessage::query()->count());
    }

    public function test_the_recorded_kinds_are_the_ones_the_library_reports(): void
    {
        $this->assertSame(AuthMailSent::KINDS, OutboundMailMessage::LIBRARY_KINDS);
        foreach (OutboundMailMessage::LIBRARY_KINDS as $kind) {
            $this->assertContains($kind, OutboundMailMessage::ACCOUNT_KINDS);
        }
    }

    /** A message sent the way the library sends it: through the mailer, then reported by its id. */
    private function libraryMail(string $kind, User $user): void
    {
        $sent = Mail::to($user->email)->send(new EmailProofMail('https://identity.example.test/email/confirm', 7));
        $this->assertInstanceOf(SentMessage::class, $sent);
        event(new AuthMailSent($kind, $user->getKey(), null, AuthMailSent::normalizeMessageId($sent->getMessageId())));
    }

    /** A Brevo transactional event about the n-th message the synthetic transport sent. */
    private function event(string $name, int $message, ?string $reason = null): array
    {
        return array_filter([
            'event' => $name,
            'email' => 'person@example.test',
            'message-id' => sprintf('<Synthetic-%d@relay.example.test>', $message),
            'reason' => $reason,
        ], fn (mixed $value): bool => $value !== null);
    }

    private function feedback(array $events): TestResponse
    {
        return $this->withToken(self::TOKEN)->postJson('/api/mail-feedback/brevo', $events);
    }
}
