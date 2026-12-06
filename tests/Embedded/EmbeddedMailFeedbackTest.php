<?php

namespace Tests\Embedded;

use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Services\Mail\OutboundMail;
use Illuminate\Mail\Mailable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Schema;
use Tests\Fixtures\SyntheticMailTransport;

/**
 * docs/mail-delivery.md: embedded, the provider's own mail is recorded through the host's mailer on
 * the provider's prefixed table, and Brevo's feedback endpoint sits under the mount prefix.
 */
class EmbeddedMailFeedbackTest extends EmbeddedTestCase
{
    private const TOKEN = 'synthetic-webhook-token-0123456789abcdef';

    private const URL = '/auth/api/mail-feedback/brevo';

    private SyntheticMailTransport $transport;

    protected function setUp(): void
    {
        parent::setUp();
        $this->transport = new SyntheticMailTransport;
        Mail::extend('synthetic', fn (): SyntheticMailTransport => $this->transport);
        config(['mail.mailers.synthetic' => ['transport' => 'synthetic'], 'mail.default' => 'synthetic']);
    }

    /** The Message-ID the host's mailer reported for one recorded provider message. */
    private function record(): string
    {
        app(EmbeddedContext::class)->run(function (): void {
            app(OutboundMail::class)->send(OutboundMailMessage::KIND_EMAIL_PROOF, 'person@example.test', new class extends Mailable
            {
                public function build(): self
                {
                    return $this->subject('Synthetic')->html('<p>Synthetic</p>');
                }
            });
        });

        return 'synthetic-'.count($this->transport->messageIds).'@relay.example.test';
    }

    private function stateOf(string $messageId): ?string
    {
        return DB::table('auth_manager_outbound_mail_messages')->where('message_id', $messageId)->value('state');
    }

    /** @return array<string, string> */
    private function event(string $event, string $messageId): array
    {
        return ['event' => $event, 'message-id' => '<'.$messageId.'>', 'email' => 'person@example.test'];
    }

    public function test_the_provider_s_mail_is_recorded_on_the_prefixed_table_through_the_host_mailer(): void
    {
        $id = $this->record();

        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, $this->stateOf($id));
        $this->assertSame(1, DB::table('auth_manager_outbound_mail_messages')->count());
        $this->assertFalse(Schema::hasTable('outbound_mail_messages'));
        $this->assertStringNotContainsString('person@example.test', json_encode(DB::table('auth_manager_outbound_mail_messages')->get()));
    }

    public function test_the_endpoint_does_not_exist_without_a_token(): void
    {
        config(['auth-manager-embedded.brevo_webhook_token' => null]);
        $this->postJson(self::URL, $this->event('delivered', $this->record()))->assertNotFound();
        $this->withToken(self::TOKEN)->postJson(self::URL, $this->event('delivered', 'x@y'))->assertNotFound();
        // Not served at the root either.
        $this->postJson('/api/mail-feedback/brevo', [])->assertNotFound();
    }

    public function test_a_missing_or_wrong_token_is_refused_and_changes_nothing(): void
    {
        config(['auth-manager-embedded.brevo_webhook_token' => self::TOKEN]);
        $id = $this->record();

        $this->postJson(self::URL, $this->event('hardBounce', $id))->assertForbidden();
        $this->postJson(self::URL.'?token=wrong', $this->event('hardBounce', $id))->assertForbidden();
        $this->withToken('wrong')->postJson(self::URL, $this->event('hardBounce', $id))->assertForbidden();

        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, $this->stateOf($id));
    }

    public function test_feedback_updates_a_recorded_message_by_bearer_token_or_query_token(): void
    {
        config(['auth-manager-embedded.brevo_webhook_token' => self::TOKEN]);
        $first = $this->record();
        $second = $this->record();

        $this->withToken(self::TOKEN)->postJson(self::URL, $this->event('delivered', $first))
            ->assertOk()->assertJson(['status' => 'ok', 'applied' => 1, 'ignored' => 0]);
        $this->postJson(self::URL.'?token='.self::TOKEN, $this->event('hardBounce', $second) + ['reason' => 'Mailbox does not exist'])
            ->assertOk()->assertJson(['applied' => 1]);

        $this->assertSame(OutboundMailMessage::STATE_DELIVERED, $this->stateOf($first));
        $this->assertSame(OutboundMailMessage::STATE_BOUNCED, $this->stateOf($second));
        $this->assertSame('hard', DB::table('auth_manager_outbound_mail_messages')->where('message_id', $second)->value('bounce_type'));
        // The bounce reached the provider's audit log on the provider's tables.
        $this->assertSame(1, DB::table('auth_manager_auth_audit_log')->where('event', 'outbound_mail_bounced')->count());
    }

    public function test_an_unknown_message_id_is_acknowledged_and_ignored_and_nothing_is_stored(): void
    {
        config(['auth-manager-embedded.brevo_webhook_token' => self::TOKEN]);
        $known = $this->record();

        $this->withToken(self::TOKEN)->postJson(self::URL, [
            $this->event('hardBounce', 'someone-elses-message@relay.example.test'),
            $this->event('opened', $known),
        ])->assertOk()->assertJson(['status' => 'ok', 'applied' => 0, 'ignored' => 2]);

        $this->assertSame(1, DB::table('auth_manager_outbound_mail_messages')->count());
        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, $this->stateOf($known));
        $this->assertSame(0, DB::table('auth_manager_auth_audit_log')->count());
    }
}
