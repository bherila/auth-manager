<?php

namespace BWH\AuthManager\Http\Requests;

use BWH\AuthManager\Services\Mail\SnsMessageVerifier;
use BWH\AuthManager\Support\Mount;
use Illuminate\Foundation\Http\FormRequest;

/**
 * POST /api/mail-feedback/ses (docs/mail-delivery.md): an Amazon SNS HTTP(S) message carrying
 * Amazon SES delivery events.
 *
 * Authenticated by what SNS itself proves, not by a shared secret in the URL:
 *
 *   1. the topic: `TopicArn` must be one of `SES_FEEDBACK_TOPIC_ARNS` (exact, comma-separated).
 *      Checked first, so a message for any other topic never makes the provider fetch anything;
 *   2. the signature: SNS's own, verified against its certificate ({@see SnsMessageVerifier}),
 *      fetched only from an https `sns.<region>.amazonaws.com` URL.
 *
 * Without a configured topic the endpoint does not exist (404). A body that is not an SNS message
 * (including raw message delivery, which SNS does not sign) is 400; a topic not allowed or a
 * signature that does not verify is 403.
 */
class SesFeedbackRequest extends FormRequest
{
    /** SNS messages are at most 256 KB; the envelope adds the signature and URLs. */
    public const MAX_BYTES = 1048576;

    /** @var array<string, mixed>|null */
    private ?array $message = null;

    /** @return list<string> the configured topic ARNs */
    public static function allowedTopics(): array
    {
        // Embedded, the host's `services` configuration is not the provider's to read or define.
        $configured = Mount::embedded()
            ? config('auth-manager-embedded.ses_feedback_topic_arns')
            : config('services.ses_feedback.topic_arns');
        $topics = is_array($configured) ? $configured : preg_split('/[\s,]+/', (string) $configured);

        return array_values(array_unique(array_filter(array_map(
            static fn (mixed $topic): string => is_string($topic) ? trim($topic) : '',
            $topics === false ? [] : $topics,
        ), static fn (string $topic): bool => $topic !== '')));
    }

    public function authorize(SnsMessageVerifier $verifier): bool
    {
        $topics = self::allowedTopics();
        abort_if($topics === [], 404);

        $message = $this->snsMessage();
        $topic = $message['TopicArn'] ?? null;
        if (! is_string($topic) || ! in_array($topic, $topics, true)) {
            return false;
        }

        return $verifier->verify($message);
    }

    /** @return array<string, mixed> */
    public function rules(): array
    {
        return [];
    }

    /**
     * The decoded SNS message. Aborts with 400 when the body is not one: not JSON, too large, an
     * unknown `Type`, or a `Type` that disagrees with SNS's `x-amz-sns-message-type` header.
     *
     * @return array<string, mixed>
     */
    public function snsMessage(): array
    {
        if ($this->message !== null) {
            return $this->message;
        }
        $body = $this->getContent();
        abort_if(strlen($body) > self::MAX_BYTES, 413);
        $message = json_decode($body, true, 16);
        abort_unless(is_array($message) && ! array_is_list($message), 400);
        $type = $message['Type'] ?? null;
        abort_unless(is_string($type) && in_array($type, SnsMessageVerifier::TYPES, true), 400);
        $header = $this->header('x-amz-sns-message-type');
        abort_if(is_string($header) && $header !== '' && $header !== $type, 400);

        return $this->message = $message;
    }
}
