<?php

namespace BWH\AuthManager\Http\Requests;

use BWH\AuthManager\Support\Mount;
use Illuminate\Foundation\Http\FormRequest;

/**
 * POST /api/mail-feedback/brevo (docs/mail-delivery.md).
 *
 * Brevo signs nothing: no HMAC, no published source addresses. The only proof a call comes from
 * the Brevo account is a shared token (`BREVO_WEBHOOK_TOKEN`), compared in constant time. It is
 * accepted as `Authorization: Bearer <token>` or as the `token` query parameter, because Brevo's
 * webhook form takes only a URL. Without a configured token the endpoint does not exist (404):
 * an unauthenticated version would let anyone mark any message bounced.
 *
 * Brevo posts one event object, or a list of them for a batched webhook; `{"events": [...]}` is
 * accepted too. Entries without an event name are dropped rather than failing the batch, since
 * Brevo redelivers a whole batch on any error.
 */
class BrevoFeedbackRequest extends FormRequest
{
    public const MAX_EVENTS = 500;

    public function authorize(): bool
    {
        // Embedded, the host's `services` configuration is not the provider's to read or define.
        $configured = (string) (Mount::embedded()
            ? config('auth-manager-embedded.brevo_webhook_token')
            : config('services.brevo.webhook_token'));
        abort_if($configured === '', 404);

        $provided = $this->bearerToken() ?? $this->query('token');

        return is_string($provided) && $provided !== '' && hash_equals($configured, $provided);
    }

    /** @return array<string, mixed> */
    public function rules(): array
    {
        return [
            'events' => ['present', 'array', 'max:'.self::MAX_EVENTS],
        ];
    }

    /** @return list<array<string, mixed>> */
    public function events(): array
    {
        /** @var list<array<string, mixed>> $events */
        $events = $this->input('events', []);

        return $events;
    }

    protected function prepareForValidation(): void
    {
        $payload = $this->json()->all();
        $events = match (true) {
            array_is_list($payload) => $payload,
            is_array($payload['events'] ?? null) => $payload['events'],
            default => [$payload],
        };
        if (! array_is_list($events)) {
            $events = [];
        }

        $this->replace(['events' => array_values(array_filter($events,
            static fn (mixed $event): bool => is_array($event) && is_string($event['event'] ?? null) && trim($event['event']) !== ''))]);
    }
}
