<?php

namespace BWH\AuthManager\Services\Mail;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Proves an Amazon SNS HTTP(S) message came from SNS (docs/mail-delivery.md).
 *
 * SNS signs every message it posts: the fields listed in {@see self::SIGNED_FIELDS}, in that order
 * (`Subject` only when set), each as `name\nvalue\n`, with RSA over SHA1 (`SignatureVersion` 1) or
 * SHA256 (2), using the key in the X.509 certificate at `SigningCertURL`. That URL is part of the message, so it is trusted
 * only on an SNS host ({@see self::isSnsUrl()}): https, `sns.<region>.amazonaws.com` (or `.com.cn`),
 * no credentials, no other port, and a `.pem` path. Anything else is refused before any request
 * leaves. The certificate is fetched without following redirects and cached, so a burst of
 * notifications costs one fetch; a failed fetch is not cached.
 *
 * The topic allow-list is checked by the caller before this runs, so a message for a topic nobody
 * configured never makes the provider fetch anything.
 */
final class SnsMessageVerifier
{
    public const TYPE_NOTIFICATION = 'Notification';

    public const TYPE_SUBSCRIPTION_CONFIRMATION = 'SubscriptionConfirmation';

    public const TYPE_UNSUBSCRIBE_CONFIRMATION = 'UnsubscribeConfirmation';

    public const TYPES = [self::TYPE_NOTIFICATION, self::TYPE_SUBSCRIPTION_CONFIRMATION, self::TYPE_UNSUBSCRIBE_CONFIRMATION];

    /** The signed fields per message type, in signing order. `Subject` is signed only when present. */
    private const SIGNED_FIELDS = [
        self::TYPE_NOTIFICATION => ['Message', 'MessageId', 'Subject', 'Timestamp', 'TopicArn', 'Type'],
        self::TYPE_SUBSCRIPTION_CONFIRMATION => ['Message', 'MessageId', 'SubscribeURL', 'Timestamp', 'Token', 'TopicArn', 'Type'],
        self::TYPE_UNSUBSCRIBE_CONFIRMATION => ['Message', 'MessageId', 'SubscribeURL', 'Timestamp', 'Token', 'TopicArn', 'Type'],
    ];

    /** The only hosts a signing certificate or a subscription confirmation is fetched from. */
    private const SNS_HOST = '/\Asns\.[a-z0-9-]{3,}\.amazonaws\.com(\.cn)?\z/';

    private const CERTIFICATE_TTL_SECONDS = 86400;

    /** True when the message's signature is SNS's: the right fields, an SNS certificate URL, a valid signature. */
    public function verify(array $message): bool
    {
        $type = $message['Type'] ?? null;
        $url = $message['SigningCertURL'] ?? null;
        $signature = is_string($message['Signature'] ?? null) ? base64_decode($message['Signature'], true) : false;
        $algorithm = match ($message['SignatureVersion'] ?? null) {
            '1' => OPENSSL_ALGO_SHA1,
            '2' => OPENSSL_ALGO_SHA256,
            default => null,
        };
        if (! is_string($type) || ! isset(self::SIGNED_FIELDS[$type]) || ! is_string($url) || ! self::isSnsUrl($url, '.pem')
            || $signature === false || $signature === '' || $algorithm === null) {
            return false;
        }
        $signed = self::stringToSign($message);
        if ($signed === null) {
            return false;
        }
        $certificate = $this->certificate($url);
        if ($certificate === null) {
            return false;
        }
        $key = @openssl_pkey_get_public($certificate);

        return $key !== false && openssl_verify($signed, $signature, $key, $algorithm) === 1;
    }

    /**
     * The exact bytes SNS signed, or null when a required field is missing or not a string.
     */
    public static function stringToSign(array $message): ?string
    {
        $fields = self::SIGNED_FIELDS[$message['Type'] ?? ''] ?? null;
        if ($fields === null) {
            return null;
        }
        $signed = '';
        foreach ($fields as $field) {
            if ($field === 'Subject' && ! isset($message['Subject'])) {
                continue;
            }
            if (! is_string($message[$field] ?? null)) {
                return null;
            }
            $signed .= $field."\n".$message[$field]."\n";
        }

        return $signed;
    }

    /**
     * An https URL on an SNS endpoint (`sns.<region>.amazonaws.com`, or `.amazonaws.com.cn`), with
     * no credentials and no port other than 443, and, when given, a path ending in `$pathSuffix`.
     */
    public static function isSnsUrl(string $url, ?string $pathSuffix = null): bool
    {
        $parts = parse_url($url);
        if (! is_array($parts) || strtolower($parts['scheme'] ?? '') !== 'https' || isset($parts['user']) || isset($parts['pass'])
            || (isset($parts['port']) && $parts['port'] !== 443)) {
            return false;
        }
        if (preg_match(self::SNS_HOST, strtolower($parts['host'] ?? '')) !== 1) {
            return false;
        }

        return $pathSuffix === null || str_ends_with($parts['path'] ?? '', $pathSuffix);
    }

    /** The PEM certificate at an SNS URL, from cache when fetched before; null when it cannot be had. */
    private function certificate(string $url): ?string
    {
        $key = 'auth-manager:sns-signing-certificate:'.hash('sha256', $url);
        $cached = Cache::get($key);
        if (is_string($cached) && $cached !== '') {
            return $cached;
        }
        try {
            $response = Http::timeout(5)->connectTimeout(5)->withoutRedirecting()->accept('*/*')->get($url);
        } catch (Throwable $failure) {
            Log::warning('The SNS signing certificate could not be fetched.', ['exception' => $failure::class]);

            return null;
        }
        $pem = $response->successful() ? $response->body() : '';
        if ($pem === '' || @openssl_x509_read($pem) === false) {
            Log::warning('The SNS signing certificate could not be fetched.', ['status' => $response->status()]);

            return null;
        }
        Cache::put($key, $pem, self::CERTIFICATE_TTL_SECONDS);

        return $pem;
    }
}
