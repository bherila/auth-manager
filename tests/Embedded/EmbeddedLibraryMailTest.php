<?php

namespace Tests\Embedded;

use BWH\Auth\Events\AuthMailSent;
use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\User;
use Illuminate\Database\QueryException;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\SentMessage;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Fixtures\SyntheticMailTransport;

/**
 * docs/mail-delivery.md: embedded, the shared sign-in library's mail sent inside the provider's
 * context is recorded on the provider's prefixed table and Brevo's feedback under the mount
 * prefix updates it. The host's own use of the same library is the host's, and records nothing.
 */
final class EmbeddedLibraryMailTest extends EmbeddedTestCase
{
    private const TOKEN = 'synthetic-webhook-token-0123456789abcdef';

    private const URL = '/auth/api/mail-feedback/brevo';

    private const TABLE = 'auth_manager_outbound_mail_messages';

    private SyntheticMailTransport $transport;

    protected function setUp(): void
    {
        parent::setUp();
        $this->transport = new SyntheticMailTransport;
        Mail::extend('synthetic', fn (): SyntheticMailTransport => $this->transport);
        config([
            'mail.mailers.synthetic' => ['transport' => 'synthetic'],
            'mail.default' => 'synthetic',
            'auth-manager-embedded.brevo_webhook_token' => self::TOKEN,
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
    public function test_each_kind_is_recorded_on_the_prefixed_table_and_feedback_updates_it(string $kind): void
    {
        $person = $this->providerAccount();
        app(EmbeddedContext::class)->run(function () use ($kind, $person): void {
            $this->libraryMail($kind, $person);
            $this->libraryMail($kind, $person);
        });

        $rows = DB::table(self::TABLE)->orderBy('id')->get();
        $this->assertCount(2, $rows);
        $this->assertSame($kind, $rows[0]->kind);
        $this->assertSame($person->id, (int) $rows[0]->user_id);
        $this->assertSame('synthetic-1@relay.example.test', $rows[0]->message_id);
        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, $rows[0]->state);
        $this->assertFalse(Schema::hasTable('outbound_mail_messages'));
        $this->assertStringNotContainsString('person@example.test', (string) json_encode($rows));

        $this->withToken(self::TOKEN)->postJson(self::URL, [
            $this->event('delivered', 1),
            $this->event('hardBounce', 2),
        ])->assertOk()->assertJson(['applied' => 2, 'ignored' => 0]);

        $this->assertSame(OutboundMailMessage::STATE_DELIVERED, DB::table(self::TABLE)->where('id', $rows[0]->id)->value('state'));
        $this->assertSame(OutboundMailMessage::STATE_BOUNCED, DB::table(self::TABLE)->where('id', $rows[1]->id)->value('state'));
        $this->assertSame('hard', DB::table(self::TABLE)->where('id', $rows[1]->id)->value('bounce_type'));
        // The provider's account is flagged, on the provider's users table.
        $this->assertNotNull(DB::table('auth_manager_users')->where('id', $person->id)->value('email_bounced_at'));
        $this->assertSame(1, DB::table('auth_manager_auth_audit_log')->where('event', 'outbound_mail_bounced')->count());
    }

    public function test_an_emailed_sign_in_code_at_the_mount_is_recorded_and_bounces(): void
    {
        $person = $this->providerAccount();

        $this->postJson('/auth/login/email-code', ['email' => 'person@example.test'])->assertOk();

        $row = DB::table(self::TABLE)->sole();
        $this->assertSame(OutboundMailMessage::KIND_SIGN_IN_CODE, $row->kind);
        $this->assertSame($person->id, (int) $row->user_id);
        $this->assertSame('synthetic-1@relay.example.test', $row->message_id);

        $this->withToken(self::TOKEN)->postJson(self::URL, $this->event('hard_bounce', 1))->assertOk()->assertJson(['applied' => 1]);
        $this->assertSame(OutboundMailMessage::STATE_BOUNCED, DB::table(self::TABLE)->value('state'));
    }

    public function test_the_host_s_own_library_mail_is_not_recorded_even_for_a_matching_account_id(): void
    {
        Exceptions::fake();
        $person = $this->providerAccount();
        // The host's account 1 and the provider's account share an id; the host's mail is not ours.
        $this->assertSame(1, $person->id);
        $this->assertSame(1, (int) DB::table('users')->value('id'));

        $this->libraryMail(AuthMailSent::SIGN_IN_CODE, $person);

        $this->assertSame(0, DB::table(self::TABLE)->count());
        // Left alone, not attempted on the host's connection and failed there.
        Exceptions::assertNothingReported();
    }

    public function test_a_failing_recorder_does_not_break_the_sign_in_at_the_mount(): void
    {
        Exceptions::fake();
        $this->providerAccount();
        Schema::drop(self::TABLE);

        $this->postJson('/auth/login/email-code', ['email' => 'person@example.test'])->assertOk();

        $this->assertCount(1, $this->transport->messageIds);
        Exceptions::assertReported(QueryException::class);
    }

    private function providerAccount(): User
    {
        return app(EmbeddedContext::class)->run(fn (): User => User::factory()->create(['email' => 'person@example.test', 'user_role' => 'user']));
    }

    /** A message sent the way the library sends it: through the mailer, then reported by its id. */
    private function libraryMail(string $kind, User $user): void
    {
        // A plain mailable: outside the provider's context its views are not there.
        $sent = Mail::to((string) $user->email)->send(new class extends Mailable
        {
            public function build(): self
            {
                return $this->subject('Synthetic')->html('<p>Synthetic</p>');
            }
        });
        $this->assertInstanceOf(SentMessage::class, $sent);
        event(new AuthMailSent($kind, $user->getKey(), null, AuthMailSent::normalizeMessageId($sent->getMessageId())));
    }

    /** @return array<string, string> */
    private function event(string $event, int $message): array
    {
        return ['event' => $event, 'message-id' => sprintf('<Synthetic-%d@relay.example.test>', $message), 'email' => 'person@example.test'];
    }
}
