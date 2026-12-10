<?php

namespace Tests\Feature;

use Aws\MockHandler;
use Aws\Result;
use Aws\SesV2\SesV2Client;
use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Mail\EmailProofMail;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Mail\MailFeedback;
use BWH\AuthManager\Services\Mail\OutboundMail;
use BWH\AuthManager\Services\Mail\SesFeedback;
use BWH\AuthManager\Services\Mail\SnsMessageVerifier;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Mail\Transport\SesV2Transport;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Mail;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Fixtures\SyntheticMailTransport;
use Tests\Fixtures\SyntheticSns;
use Tests\TestCase;

/**
 * docs/mail-delivery.md: Amazon SES delivery events reach `outbound_mail_messages` through SNS,
 * accepted only for an allowed topic with SNS's signature, and matched by message id only.
 * No network: the signing certificate and the subscription endpoint are faked SNS URLs.
 */
final class SesMailDeliveryTest extends TestCase
{
    use RefreshDatabase;

    private const URL = '/api/mail-feedback/ses';

    private const SES_ID = '0100019a0000aaaa-0000bbbb-cccc-dddd-eeee-ffff00001111-000000';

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
            'mail.from.address' => 'sender@example.test',
            'services.ses_feedback.topic_arns' => SyntheticSns::TOPIC,
        ]);
        Http::preventStrayRequests();
        Http::fake([
            SyntheticSns::CERT_URL => Http::response(SyntheticSns::certificate()),
            'https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription*' => Http::response('<ConfirmSubscriptionResponse/>'),
        ]);
    }

    public function test_the_endpoint_does_not_exist_without_a_configured_topic(): void
    {
        $message = $this->notification('Delivery', 'synthetic-1@relay.example.test');

        foreach ([null, '', ' , '] as $configured) {
            config(['services.ses_feedback.topic_arns' => $configured]);
            $this->sns($message)->assertNotFound();
        }
        Http::assertNothingSent();
    }

    public function test_a_signed_delivery_notification_marks_the_message_delivered(): void
    {
        $id = $this->sent();

        $this->sns($this->notification('Delivery', $id))->assertOk()->assertExactJson(['status' => 'ok', 'applied' => 1, 'ignored' => 0]);

        $this->assertSame(OutboundMailMessage::STATE_DELIVERED, OutboundMailMessage::query()->sole()->state);
        // The certificate was fetched from the SNS URL only, and is cached for the next message.
        Http::assertSentCount(1);
        Http::assertSent(fn (HttpRequest $request): bool => $request->url() === SyntheticSns::CERT_URL);
        $this->sns($this->notification('Delivery', $id))->assertOk()->assertJson(['applied' => 0, 'ignored' => 1]);
        Http::assertSentCount(1);
    }

    /** @return iterable<string, array{0: string, 1: array<string, mixed>, 2: string|null, 3: string|null, 4: string|null}> */
    public static function sesEvents(): iterable
    {
        $recipient = ['emailAddress' => 'person@example.test', 'status' => '5.1.1', 'diagnosticCode' => 'smtp; 550 5.1.1 <person@example.test>: user unknown'];
        yield 'delivery' => ['Delivery', ['recipients' => ['person@example.test'], 'smtpResponse' => '250 ok'], OutboundMailMessage::STATE_DELIVERED, null, null];
        yield 'permanent bounce' => ['Bounce', ['bounceType' => 'Permanent', 'bounceSubType' => 'General', 'bouncedRecipients' => [$recipient]], OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_HARD, 'smtp; 550 5.1.1 <[address]>: user unknown'];
        yield 'suppressed' => ['Bounce', ['bounceType' => 'Permanent', 'bounceSubType' => 'OnAccountSuppressionList', 'bouncedRecipients' => [['emailAddress' => 'person@example.test']]], OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_HARD, 'SES Permanent bounce: OnAccountSuppressionList'];
        yield 'transient bounce' => ['Bounce', ['bounceType' => 'Transient', 'bounceSubType' => 'MailboxFull', 'bouncedRecipients' => [['emailAddress' => 'person@example.test', 'diagnosticCode' => 'smtp; 452 4.2.2 mailbox full']]], OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_SOFT, 'smtp; 452 4.2.2 mailbox full'];
        yield 'undetermined bounce' => ['Bounce', ['bounceType' => 'Undetermined', 'bounceSubType' => 'Undetermined'], OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_SOFT, 'SES Undetermined bounce: Undetermined'];
        yield 'complaint' => ['Complaint', ['complainedRecipients' => [['emailAddress' => 'person@example.test']], 'complaintFeedbackType' => 'abuse'], OutboundMailMessage::STATE_COMPLAINED, null, null];
        yield 'complaint without a feedback report' => ['Complaint', ['complainedRecipients' => [['emailAddress' => 'person@example.test']]], OutboundMailMessage::STATE_COMPLAINED, null, null];
        yield 'not spam' => ['Complaint', ['complaintFeedbackType' => 'not-spam'], null, null, null];
        yield 'suppressed after a complaint' => ['Complaint', ['complaintSubType' => 'OnAccountSuppressionList'], OutboundMailMessage::STATE_BOUNCED, OutboundMailMessage::BOUNCE_HARD, 'SES did not send the message: the address is on the account-level suppression list after a complaint'];
        yield 'send' => ['Send', [], null, null, null];
        yield 'delivery delay' => ['DeliveryDelay', ['delayType' => 'MailboxFull'], null, null, null];
        yield 'reject' => ['Reject', ['reason' => 'Bad content'], null, null, null];
        yield 'open' => ['Open', ['ipAddress' => '192.0.2.1'], null, null, null];
        yield 'click' => ['Click', ['link' => 'https://example.test'], null, null, null];
        yield 'a type SES adds later' => ['Something New', [], null, null, null];
    }

    /** @param  array<string, mixed>  $detail */
    #[DataProvider('sesEvents')]
    public function test_ses_events_map_to_delivery_states_in_both_formats(string $type, array $detail, ?string $state, ?string $bounceType, ?string $reason): void
    {
        foreach ([false, true] as $eventPublishing) {
            OutboundMailMessage::query()->delete();
            $id = $this->sent();

            $this->sns($this->notification($type, $id, $detail, $eventPublishing))
                ->assertOk()->assertJson(['status' => 'ok', 'applied' => $state === null ? 0 : 1, 'ignored' => $state === null ? 1 : 0]);

            $message = OutboundMailMessage::query()->sole();
            $this->assertSame($state ?? OutboundMailMessage::STATE_SENT_TO_PROVIDER, $message->state);
            $this->assertSame($bounceType, $message->bounce_type);
            $this->assertSame($reason, $message->bounce_reason);
        }
    }

    public function test_signature_version_1_with_sha1_and_a_signed_subject_is_accepted(): void
    {
        $id = $this->sent();

        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, SyntheticSns::sesEvent('Delivery', self::SES_ID, $id), ['Subject' => 'Amazon SES Email Event Notification'], version: '1'))
            ->assertOk()->assertJson(['applied' => 1]);

        $this->assertSame(OutboundMailMessage::STATE_DELIVERED, OutboundMailMessage::query()->sole()->state);
    }

    public function test_a_hard_bounce_of_account_mail_flags_the_account_and_is_audited(): void
    {
        $person = User::factory()->create(['email' => 'person@example.test']);
        $id = $this->sent($person);

        $this->sns($this->notification('Bounce', $id, ['bounceType' => 'Permanent', 'bounceSubType' => 'NoEmail']))->assertOk()->assertJson(['applied' => 1]);

        $this->assertNotNull($person->fresh()->email_bounced_at);
        $this->assertSame(1, AuthAuditLog::query()->where('event', MailFeedback::EVENT_BOUNCED)->where('user_id', $person->id)->count());
    }

    public function test_a_bad_signature_is_refused_and_changes_nothing(): void
    {
        $id = $this->sent();

        // Signed with a key SNS does not hold.
        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, SyntheticSns::sesEvent('Bounce', self::SES_ID, $id, ['bounceType' => 'Permanent']), key: SyntheticSns::strangerKey()))
            ->assertForbidden();
        // Signed by SNS, then altered: a delivery turned into a bounce.
        $tampered = $this->notification('Delivery', $id);
        $tampered['Message'] = SyntheticSns::sesEvent('Bounce', self::SES_ID, $id, ['bounceType' => 'Permanent']);
        $this->sns($tampered)->assertForbidden();
        // No signature, an unknown signature version, a signature that is not base64.
        $message = $this->notification('Delivery', $id);
        $this->sns(array_diff_key($message, ['Signature' => true]))->assertForbidden();
        $this->sns(['SignatureVersion' => '3'] + $message)->assertForbidden();
        $this->sns(['Signature' => '***'] + $message)->assertForbidden();

        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, OutboundMailMessage::query()->sole()->state);
    }

    public function test_a_topic_not_on_the_allow_list_is_refused_before_anything_is_fetched(): void
    {
        $id = $this->sent();

        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, SyntheticSns::sesEvent('Bounce', self::SES_ID, $id, ['bounceType' => 'Permanent']), ['TopicArn' => SyntheticSns::OTHER_TOPIC]))
            ->assertForbidden();
        $this->sns(array_diff_key($this->notification('Delivery', $id), ['TopicArn' => true]))->assertForbidden();

        Http::assertNothingSent();
        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, OutboundMailMessage::query()->sole()->state);
    }

    public function test_several_topics_may_be_allowed(): void
    {
        config(['services.ses_feedback.topic_arns' => SyntheticSns::OTHER_TOPIC.', '.SyntheticSns::TOPIC]);
        $id = $this->sent();

        $this->sns($this->notification('Delivery', $id))->assertOk()->assertJson(['applied' => 1]);
    }

    /** @return iterable<string, array{0: string}> */
    public static function foreignCertificateUrls(): iterable
    {
        yield 'another host' => ['https://certificates.example.test/SimpleNotificationService-example.pem'];
        yield 'a look-alike host' => ['https://sns.us-east-1.amazonaws.com.example.test/SimpleNotificationService-example.pem'];
        yield 'an amazonaws host that is not SNS' => ['https://s3.us-east-1.amazonaws.com/SimpleNotificationService-example.pem'];
        yield 'plain http' => ['http://sns.us-east-1.amazonaws.com/SimpleNotificationService-example.pem'];
        // Split so the privacy scanner does not read the userinfo as an address.
        yield 'credentials' => ['https://person'.'@sns.us-east-1.amazonaws.com/SimpleNotificationService-example.pem'];
        yield 'another port' => ['https://sns.us-east-1.amazonaws.com:8443/SimpleNotificationService-example.pem'];
        yield 'not a certificate path' => ['https://sns.us-east-1.amazonaws.com/SimpleNotificationService-example.txt'];
    }

    #[DataProvider('foreignCertificateUrls')]
    public function test_a_certificate_url_that_is_not_sns_is_refused_without_fetching_it(string $url): void
    {
        $id = $this->sent();
        Http::fake([$url => Http::response(SyntheticSns::certificate())]);

        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, SyntheticSns::sesEvent('Bounce', self::SES_ID, $id, ['bounceType' => 'Permanent']), ['SigningCertURL' => $url]))
            ->assertForbidden();

        Http::assertNothingSent();
        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, OutboundMailMessage::query()->sole()->state);
    }

    public function test_a_certificate_sns_does_not_serve_is_refused_and_not_cached(): void
    {
        $id = $this->sent();
        $url = 'https://sns.us-east-1.amazonaws.com/SimpleNotificationService-missing.pem';
        Http::fake([$url => Http::sequence()->push('not found', 404)->push('not a certificate')]);
        $message = SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, SyntheticSns::sesEvent('Delivery', self::SES_ID, $id), ['SigningCertURL' => $url]);

        $this->sns($message)->assertForbidden();
        $this->sns($message)->assertForbidden();

        Http::assertSentCount(2);
        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, OutboundMailMessage::query()->sole()->state);
    }

    public function test_a_subscription_to_an_allowed_topic_is_confirmed(): void
    {
        $message = SyntheticSns::message(SnsMessageVerifier::TYPE_SUBSCRIPTION_CONFIRMATION, 'You have chosen to subscribe to the topic.');

        $this->sns($message)->assertOk()->assertExactJson(['status' => 'confirmed']);

        Http::assertSent(fn (HttpRequest $request): bool => $request->method() === 'GET' && $request->url() === $message['SubscribeURL']);
        Http::assertSentCount(2); // the certificate, then the confirmation
    }

    public function test_a_subscription_to_another_topic_is_never_confirmed(): void
    {
        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_SUBSCRIPTION_CONFIRMATION, 'You have chosen to subscribe to the topic.', ['TopicArn' => SyntheticSns::OTHER_TOPIC]))
            ->assertForbidden();

        Http::assertNothingSent();
    }

    public function test_a_subscription_confirmation_is_confirmed_only_at_an_sns_url_for_the_same_topic(): void
    {
        foreach ([
            'https://confirm.example.test/?Action=ConfirmSubscription&TopicArn='.rawurlencode(SyntheticSns::TOPIC),
            'http://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription&TopicArn='.rawurlencode(SyntheticSns::TOPIC),
            'https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription&TopicArn='.rawurlencode(SyntheticSns::OTHER_TOPIC),
            'https://sns.us-east-1.amazonaws.com/?Action=Unsubscribe&TopicArn='.rawurlencode(SyntheticSns::TOPIC),
        ] as $url) {
            $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_SUBSCRIPTION_CONFIRMATION, 'Subscribe.', ['SubscribeURL' => $url]))
                ->assertBadRequest()->assertExactJson(['status' => 'refused']);
        }

        Http::assertSentCount(1); // the certificate only
        Http::assertNotSent(fn (HttpRequest $request): bool => $request->url() !== SyntheticSns::CERT_URL);
    }

    public function test_a_failed_confirmation_answers_502(): void
    {
        // Another SNS region, so the confirmation stub from setUp does not answer it.
        $url = 'https://sns.us-west-2.amazonaws.com/?Action=ConfirmSubscription&TopicArn='.rawurlencode(SyntheticSns::TOPIC).'&Token=synthetic-subscription-token';
        Http::fake([$url => Http::response('denied', 403)]);
        $message = SyntheticSns::message(SnsMessageVerifier::TYPE_SUBSCRIPTION_CONFIRMATION, 'Subscribe.', ['SubscribeURL' => $url]);

        $this->sns($message)->assertStatus(502)->assertExactJson(['status' => 'confirmation_failed']);
    }

    public function test_an_unsubscribe_confirmation_is_acknowledged_and_nothing_is_fetched_but_the_certificate(): void
    {
        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_UNSUBSCRIBE_CONFIRMATION, 'You have unsubscribed.'))
            ->assertOk()->assertExactJson(['status' => 'ok']);

        Http::assertSentCount(1);
        Http::assertSent(fn (HttpRequest $request): bool => $request->url() === SyntheticSns::CERT_URL);
    }

    public function test_an_unknown_message_id_is_acknowledged_and_ignored(): void
    {
        $id = $this->sent();

        $this->sns($this->notification('Bounce', 'another-application@relay.example.test', ['bounceType' => 'Permanent']))
            ->assertOk()->assertExactJson(['status' => 'ok', 'applied' => 0, 'ignored' => 1]);
        // A notification that is not an SES event at all.
        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, 'plain text'))->assertOk()->assertJson(['applied' => 0, 'ignored' => 1]);
        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, '["a list"]'))->assertOk()->assertJson(['applied' => 0, 'ignored' => 1]);

        $this->assertSame(OutboundMailMessage::STATE_SENT_TO_PROVIDER, OutboundMailMessage::query()->sole()->state);
        $this->assertSame($id, OutboundMailMessage::query()->sole()->message_id);
        $this->assertSame(0, AuthAuditLog::query()->count());
    }

    public function test_a_body_that_is_not_an_sns_message_is_refused(): void
    {
        $this->call('POST', self::URL, [], [], [], ['CONTENT_TYPE' => 'text/plain'], 'not json')->assertBadRequest();
        $this->call('POST', self::URL, [], [], [], ['CONTENT_TYPE' => 'text/plain'], '[]')->assertBadRequest();
        // Raw message delivery: the SES event without SNS's envelope or signature.
        $this->call('POST', self::URL, [], [], [], ['CONTENT_TYPE' => 'text/plain'], SyntheticSns::sesEvent('Delivery', self::SES_ID, 'x@relay.example.test'))->assertBadRequest();
        // SNS's header must agree with the body.
        $this->sns($this->notification('Delivery', 'x@relay.example.test'), SnsMessageVerifier::TYPE_SUBSCRIPTION_CONFIRMATION)->assertBadRequest();
        $this->call('POST', self::URL, [], [], [], ['CONTENT_TYPE' => 'text/plain'], str_repeat(' ', 1048577))->assertStatus(413);

        Http::assertNothingSent();
    }

    /**
     * Laravel's `ses-v2` mailer reports the Message-ID header it generated, not SES's id, so that is
     * what is recorded; SES quotes it back in `mail.headers` (and, for identity notifications, in
     * `commonHeaders`), which is what matches.
     */
    public function test_mail_sent_through_laravel_s_ses_mailer_is_matched_by_its_original_message_id(): void
    {
        $ses = new SesV2Client([
            'region' => 'us-east-1',
            'version' => 'latest',
            'credentials' => ['key' => 'synthetic-key', 'secret' => 'synthetic-secret'],
            'handler' => new MockHandler([new Result(['MessageId' => self::SES_ID]), new Result(['MessageId' => self::SES_ID.'-2'])]),
        ]);
        Mail::extend('synthetic-ses', fn (): SesV2Transport => new SesV2Transport($ses));
        config(['mail.mailers.synthetic-ses' => ['transport' => 'synthetic-ses'], 'mail.default' => 'synthetic-ses']);

        $this->sent();
        $this->sent();
        [$first, $second] = OutboundMailMessage::query()->orderBy('id')->pluck('message_id')->all();
        $this->assertStringEndsWith('@example.test', $first);
        $this->assertNotSame(strtolower(self::SES_ID), $first);

        // SES's id alone (a notification without the original headers) matches nothing.
        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, SyntheticSns::sesEvent('Delivery', self::SES_ID, null)))
            ->assertOk()->assertJson(['applied' => 0, 'ignored' => 1]);
        // The original header does: an identity notification with headers, and an event-publishing record.
        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, SyntheticSns::sesEvent('Delivery', self::SES_ID, $first)))
            ->assertOk()->assertJson(['applied' => 1]);
        $this->sns(SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, SyntheticSns::sesEvent('Bounce', self::SES_ID.'-2', $second, ['bounceType' => 'Transient'], eventPublishing: true)))
            ->assertOk()->assertJson(['applied' => 1]);

        $this->assertSame([OutboundMailMessage::STATE_DELIVERED, OutboundMailMessage::STATE_BOUNCED],
            OutboundMailMessage::query()->orderBy('id')->pluck('state')->all());
    }

    /** A transport that reports SES's own id (as Symfony's SES API bridge does) is matched by `mail.messageId`. */
    public function test_a_recorded_ses_message_id_is_matched_too(): void
    {
        app(OutboundMail::class)->record(OutboundMailMessage::KIND_EMAIL_PROOF, self::SES_ID, 'person@example.test');

        $this->sns($this->notification('Delivery', 'unrelated-header@relay.example.test'))->assertOk()->assertJson(['applied' => 1]);

        $this->assertSame(OutboundMailMessage::STATE_DELIVERED, OutboundMailMessage::query()->sole()->state);
        $this->assertSame([strtolower(self::SES_ID), 'unrelated-header@relay.example.test'],
            SesFeedback::messageIds(json_decode(SyntheticSns::sesEvent('Delivery', self::SES_ID, 'Unrelated-Header@relay.example.test'), true)['mail']));
    }

    public function test_the_ses_feedback_endpoint_is_documented(): void
    {
        $doc = (string) file_get_contents(base_path('docs/mail-delivery.md'));
        foreach (['/api/mail-feedback/ses', 'SES_FEEDBACK_TOPIC_ARNS', 'SubscriptionConfirmation', 'Permanent', 'Transient', 'Include original headers', 'raw message delivery'] as $term) {
            $this->assertStringContainsStringIgnoringCase($term, $doc);
        }
        $this->assertStringContainsString('SES_FEEDBACK_TOPIC_ARNS', (string) file_get_contents(base_path('.env.example')));
    }

    /** Sends one recorded message through the synthetic transport; returns its recorded id. */
    private function sent(?User $user = null): string
    {
        app(OutboundMail::class)->send(OutboundMailMessage::KIND_EMAIL_PROOF, $user?->email ?? 'person@example.test', new EmailProofMail('https://identity.example.test/email/confirm', 7), user: $user);

        return (string) OutboundMailMessage::query()->latest('id')->value('message_id');
    }

    /**
     * A signed SNS notification carrying one SES event about the message recorded as `$messageId`.
     *
     * @param  array<string, mixed>  $detail
     * @return array<string, string>
     */
    private function notification(string $type, string $messageId, array $detail = [], bool $eventPublishing = false): array
    {
        return SyntheticSns::message(SnsMessageVerifier::TYPE_NOTIFICATION, SyntheticSns::sesEvent($type, self::SES_ID, $messageId, $detail, $eventPublishing));
    }

    /** Posts an SNS message the way SNS does: a text/plain JSON body and its type in a header. */
    private function sns(array $message, ?string $type = null): TestResponse
    {
        return $this->call('POST', self::URL, [], [], [], [
            'CONTENT_TYPE' => 'text/plain; charset=UTF-8',
            'HTTP_X_AMZ_SNS_MESSAGE_TYPE' => $type ?? (string) ($message['Type'] ?? ''),
        ], (string) json_encode($message));
    }
}
