<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Requests\SesFeedbackRequest;
use BWH\AuthManager\Services\Mail\SesFeedback;
use BWH\AuthManager\Services\Mail\SnsMessageVerifier;
use Illuminate\Http\JsonResponse;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Amazon SES delivery events for the mail this provider sent, delivered by SNS
 * (docs/mail-delivery.md). The request has already proved the message is SNS's, for an allowed topic.
 *
 *   SubscriptionConfirmation  confirmed by fetching its SubscribeURL, which must be an SNS URL
 *                             confirming this same topic; 502 when SNS does not answer
 *   UnsubscribeConfirmation   acknowledged; the provider does not resubscribe itself
 *   Notification              one SES event, always 200: SNS retries anything else, and an event
 *                             this provider ignores or a message it never sent is not an error
 *
 * The counts say nothing about which messages or addresses.
 */
final class SesFeedbackController
{
    public function __invoke(SesFeedbackRequest $request, SesFeedback $feedback): JsonResponse
    {
        $message = $request->snsMessage();

        return match ($message['Type']) {
            SnsMessageVerifier::TYPE_SUBSCRIPTION_CONFIRMATION => $this->confirm($message),
            SnsMessageVerifier::TYPE_UNSUBSCRIBE_CONFIRMATION => $this->unsubscribed($message),
            default => $this->notification($message, $feedback),
        };
    }

    /** @param  array<string, mixed>  $message */
    private function notification(array $message, SesFeedback $feedback): JsonResponse
    {
        $event = json_decode((string) $message['Message'], true, 64);

        return response()->json(['status' => 'ok', ...(is_array($event) && ! array_is_list($event)
            ? $feedback->process($event)
            : ['applied' => 0, 'ignored' => 1])]);
    }

    /** @param  array<string, mixed>  $message */
    private function confirm(array $message): JsonResponse
    {
        $url = $message['SubscribeURL'] ?? null;
        if (! is_string($url) || ! self::confirmsTopic($url, (string) $message['TopicArn'])) {
            return response()->json(['status' => 'refused'], 400);
        }
        try {
            $confirmed = Http::timeout(10)->connectTimeout(5)->withoutRedirecting()->get($url)->successful();
        } catch (Throwable $failure) {
            Log::warning('The SNS subscription for SES delivery feedback could not be confirmed.', ['exception' => $failure::class]);
            $confirmed = false;
        }
        if (! $confirmed) {
            return response()->json(['status' => 'confirmation_failed'], 502);
        }
        Log::info('Confirmed the SNS subscription for SES delivery feedback.', ['topic' => $message['TopicArn']]);

        return response()->json(['status' => 'confirmed']);
    }

    /** @param  array<string, mixed>  $message */
    private function unsubscribed(array $message): JsonResponse
    {
        Log::info('SNS reported the SES delivery feedback subscription was removed.', ['topic' => $message['TopicArn']]);

        return response()->json(['status' => 'ok']);
    }

    /** An SNS URL that confirms a subscription to exactly this topic. */
    private static function confirmsTopic(string $url, string $topic): bool
    {
        if (! SnsMessageVerifier::isSnsUrl($url)) {
            return false;
        }
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        return ($query['Action'] ?? null) === 'ConfirmSubscription' && ($query['TopicArn'] ?? null) === $topic;
    }
}
