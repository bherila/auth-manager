<?php

namespace Tests\Embedded;

use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Services\Mail\OutboundMail;
use BWH\AuthManager\Services\Mail\SnsMessageVerifier;
use Illuminate\Mail\Mailable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Mail;
use Illuminate\Testing\TestResponse;
use Tests\Fixtures\SyntheticMailTransport;
use Tests\Fixtures\SyntheticSns;

/**
 * docs/mail-delivery.md, docs/embedded-mode.md: embedded, Amazon SES feedback through SNS is served
 * under the mount prefix, configured from auth-manager-embedded, and reaches the provider's
 * prefixed table only.
 */
class EmbeddedSesFeedbackTest extends EmbeddedTestCase
{
    private const URL = '/auth/api/mail-feedback/ses';

    private const SES_ID = '0100019a0000aaaa-0000bbbb-cccc-dddd-eeee-ffff00002222-000000';

    private SyntheticMailTransport $transport;

    protected function setUp(): void
    {
        parent::setUp();
        $this->transport = new SyntheticMailTransport;
        Mail::extend('synthetic', fn (): SyntheticMailTransport => $this->transport);
        config(['mail.mailers.synthetic' => ['transport' => 'synthetic'], 'mail.default' => 'synthetic']);
        Http::preventStrayRequests();
        Http::fake([
            SyntheticSns::CERT_URL => Http::response(SyntheticSns::certificate()),
            'https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription*' => Http::response('<ConfirmSubscriptionResponse/>'),
        ]);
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

    /** @param  array<string, mixed>  $detail */
    private function notification(string $type, string $messageId, array $detail = []): array
    {
        return SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, SyntheticSns::sesEvent($type, self::SES_ID, $messageId, $detail, eventPublishing: true));
    }

    private function sns(array $message, string $url = self::URL): TestResponse
    {
        return $this->call('POST', $url, [], [], [], [
            'CONTENT_TYPE' => 'text/plain; charset=UTF-8',
            'HTTP_X_AMZ_SNS_MESSAGE_TYPE' => (string) $message['Type'],
        ], (string) json_encode($message));
    }

    public function test_the_endpoint_does_not_exist_without_a_topic_and_the_host_s_services_do_not_enable_it(): void
    {
        config(['auth-manager-embedded.ses_feedback_topic_arns' => null, 'services.ses_feedback.topic_arns' => SyntheticSns::TOPIC]);

        $this->sns($this->notification('Delivery', $this->record()))->assertNotFound();
        // Not served at the root either.
        $this->sns($this->notification('Delivery', 'x@relay.example.test'), '/api/mail-feedback/ses')->assertNotFound();
        Http::assertNothingSent();
    }

    public function test_signed_feedback_updates_the_provider_s_message_under_the_prefix(): void
    {
        config(['auth-manager-embedded.ses_feedback_topic_arns' => SyntheticSns::TOPIC]);
        $delivered = $this->record();
        $bounced = $this->record();

        $this->sns($this->notification('Delivery', $delivered))->assertOk()->assertExactJson(['status' => 'ok', 'applied' => 1, 'ignored' => 0]);
        $this->sns($this->notification('Bounce', $bounced, ['bounceType' => 'Permanent', 'bounceSubType' => 'General']))->assertOk()->assertJson(['applied' => 1]);

        $this->assertSame(OutboundMailMessage::STATE_DELIVERED, $this->stateOf($delivered));
        $this->assertSame(OutboundMailMessage::STATE_BOUNCED, $this->stateOf($bounced));
        $this->assertSame('hard', DB::table('auth_manager_outbound_mail_messages')->where('message_id', $bounced)->value('bounce_type'));
        $this->assertSame(1, DB::table('auth_manager_auth_audit_log')->where('event', 'outbound_mail_bounced')->count());
    }

    public function test_a_wrong_topic_or_signature_is_refused_and_the_host_s_mail_is_ignored(): void
    {
        config(['auth-manager-embedded.ses_feedback_topic_arns' => SyntheticSns::TOPIC]);
        $id = $this->record();

        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, SyntheticSns::sesEvent('Bounce', self::SES_ID, $id, ['bounceType' => 'Permanent']), ['TopicArn' => SyntheticSns::OTHER_TOPIC]))->assertForbidden();
        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, SyntheticSns::sesEvent('Bounce', self::SES_ID, $id, ['bounceType' => 'Permanent']), key: SyntheticSns::strangerKey()))->assertForbidden();
        $this->sns($this->notification('Bounce', 'host-mail@relay.example.test', ['bounceType' => 'Permanent']))->assertOk()->assertJson(['applied' => 0, 'ignored' => 1]);

        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, $this->stateOf($id));
        $this->assertSame(1, DB::table('auth_manager_outbound_mail_messages')->count());
        $this->assertSame(0, DB::table('auth_manager_auth_audit_log')->count());
    }

    public function test_the_subscription_is_confirmed_for_the_allowed_topic_only(): void
    {
        config(['auth-manager-embedded.ses_feedback_topic_arns' => SyntheticSns::TOPIC]);

        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_SUBSCRIPTION_CONFIRMATION, 'Subscribe.', ['TopicArn' => SyntheticSns::OTHER_TOPIC]))->assertForbidden();
        Http::assertNothingSent();

        $message = SyntheticSns::message(SnsMessageVerifier::TYPE_SUBSCRIPTION_CONFIRMATION, 'Subscribe.');
        $this->sns($message)->assertOk()->assertExactJson(['status' => 'confirmed']);
        Http::assertSent(fn ($request): bool => $request->url() === $message['SubscribeURL']);
    }
}
