<?php

namespace Tests\Fixtures;

use BWH\AuthManager\Services\Mail\SnsMessageVerifier;
use RuntimeException;

/**
 * Amazon SNS messages for tests, signed the way SNS signs them, with a key and self-signed
 * certificate generated here. Nothing is real: the topic is synthetic, and the certificate is
 * served to the provider through a faked HTTP client at an SNS-shaped URL.
 */
final class SyntheticSns
{
    public const TOPIC = 'arn:aws:sns:us-east-1:000000000000:example-ses-feedback';

    public const OTHER_TOPIC = 'arn:aws:sns:us-east-1:000000000000:example-other-topic';

    public const CERT_URL = 'https://sns.us-east-1.amazonaws.com/SimpleNotificationService-example.pem';

    private static ?string $certificate = null;

    private static mixed $key = null;

    /** The PEM certificate the faked SNS host serves. */
    public static function certificate(): string
    {
        self::generate();

        return (string) self::$certificate;
    }

    /**
     * A signed SNS message.
     *
     * @param  array<string, string>  $fields  overrides and extra fields, signed with the rest
     * @return array<string, string>
     */
    public static function message(string $type, string $body, array $fields = [], string $version = '2', mixed $key = null): array
    {
        self::generate();
        $message = [
            'Type' => $type,
            'MessageId' => '00000000-0000-4000-8000-'.str_pad((string) random_int(0, 999999), 12, '0', STR_PAD_LEFT),
            'TopicArn' => self::TOPIC,
            'Message' => $body,
            'Timestamp' => '2026-12-07T12:00:00.000Z',
            'SignatureVersion' => $version,
            'SigningCertURL' => self::CERT_URL,
        ];
        if ($type !== SnsMessageVerifier::TYPE_NOTIFICATION) {
            $message['Token'] = 'synthetic-subscription-token';
            $message['SubscribeURL'] = 'https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription&TopicArn='.rawurlencode($fields['TopicArn'] ?? self::TOPIC).'&Token=synthetic-subscription-token';
        }
        $message = [...$message, ...$fields];

        return self::sign($message, $key);
    }

    /**
     * Signs (or re-signs) a message over its signed fields.
     *
     * @param  array<string, string>  $message
     * @return array<string, string>
     */
    public static function sign(array $message, mixed $key = null): array
    {
        self::generate();
        $signed = SnsMessageVerifier::stringToSign($message) ?? throw new RuntimeException('Not a signable SNS message.');
        $algorithm = ($message['SignatureVersion'] ?? '2') === '1' ? OPENSSL_ALGO_SHA1 : OPENSSL_ALGO_SHA256;
        if (! openssl_sign($signed, $signature, $key ?? self::$key, $algorithm)) {
            throw new RuntimeException('The synthetic SNS message could not be signed.');
        }
        $message['Signature'] = base64_encode($signature);

        return $message;
    }

    /** A key SNS does not have: signing with it must fail verification. */
    public static function strangerKey(): mixed
    {
        return openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    }

    /**
     * One SES event record as SES publishes it to SNS.
     *
     * @param  array<string, mixed>  $detail  the event's own object (`bounce`, `complaint`, `delivery`)
     */
    public static function sesEvent(string $type, string $sesMessageId, ?string $headerMessageId, array $detail = [], bool $eventPublishing = false): string
    {
        $headers = $headerMessageId === null ? [] : [
            ['name' => 'From', 'value' => 'Example Provider <sender@example.test>'],
            ['name' => 'To', 'value' => 'person@example.test'],
            ['name' => 'Message-ID', 'value' => '<'.$headerMessageId.'>'],
            ['name' => 'Subject', 'value' => 'Synthetic'],
        ];
        $mail = [
            'timestamp' => '2026-12-07T11:59:58.000Z',
            'messageId' => $sesMessageId,
            'source' => 'sender@example.test',
            'destination' => ['person@example.test'],
        ];
        if ($headers !== []) {
            $mail['headersTruncated'] = false;
            $mail['headers'] = $headers;
            // Identity notifications quote the submitted Message-ID here; event publishing quotes SES's.
            $mail['commonHeaders'] = ['from' => ['Example Provider <sender@example.test>'], 'to' => ['person@example.test'], 'subject' => 'Synthetic',
                'messageId' => $eventPublishing ? $sesMessageId : '<'.$headerMessageId.'>'];
        }

        return (string) json_encode([
            $eventPublishing ? 'eventType' : 'notificationType' => $type,
            'mail' => $mail,
            ...($detail === [] ? [] : [strtolower($type) => $detail]),
        ]);
    }

    private static function generate(): void
    {
        if (self::$certificate !== null) {
            return;
        }
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $csr = openssl_csr_new(['commonName' => 'sns.example.test'], $key, ['digest_alg' => 'sha256']);
        $certificate = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha256']);
        if ($key === false || $certificate === false || ! openssl_x509_export($certificate, $pem)) {
            throw new RuntimeException('The synthetic SNS certificate could not be generated.');
        }
        self::$key = $key;
        self::$certificate = $pem;
    }
}
