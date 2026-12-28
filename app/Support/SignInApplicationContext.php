<?php

namespace BWH\AuthManager\Support;

use BWH\AuthManager\Models\RegisteredApplication;
use Illuminate\Http\Request;

/**
 * The registered application a sign-in was started for, kept apart from `url.intended`.
 *
 * `url.intended` is single-use: the first sign-in to complete consumes it. When the application
 * then refuses that sign-in (an unconfirmed address, say) and the person comes back and signs in
 * again, by emailed code for instance, the second sign-in found nothing and stopped at this
 * provider's home: a dead end for someone who came from an application.
 *
 * Showing the sign-in page now remembers which registered application its authorization request
 * names. Only the client identifier is kept, never a URL or OAuth state. Where a sign-in would
 * otherwise fall back to the provider home, it goes to `sign-in-return` instead. That rechecks the
 * application, the static client and the person's grant, then opens the application's trusted
 * launch URL to start a fresh OAuth flow (see ApplicationSignInReturnController).
 */
final readonly class SignInApplicationContext
{
    public const SESSION_KEY = 'auth_manager_sign_in_application';

    /** Long enough to come back after a refused sign-in; short enough not to surprise later. */
    private const TTL_SECONDS = 1800;

    public function __construct(private ApplicationSignInReturn $returns) {}

    /** Called whenever the sign-in page is shown. */
    public function remember(Request $request): void
    {
        $clientId = $this->returns->clientId($request, fromIntended: true);
        if ($clientId !== null) {
            $request->session()->put(self::SESSION_KEY, ['client_id' => $clientId, 'at' => now()->getTimestamp()]);

            return;
        }

        // Another destination (settings, an invitation, a direct visit's page) owns this sign-in.
        // A page shown again after the intended URL was consumed keeps the earlier context.
        $intended = $request->session()->get('url.intended');
        if (is_string($intended) && $intended !== '') {
            $this->forget($request);
        }
    }

    /** Where a completed sign-in lands when nothing asked to be returned to. */
    public function landingUrl(Request $request): string
    {
        $clientId = $this->clientId($request);

        return $clientId === null
            ? route('auth-manager.home', absolute: false)
            : route('auth-manager.sign-in-return', ['client_id' => $clientId], absolute: false);
    }

    /** The registered application this sign-in was started for, while the context lasts. */
    public function application(Request $request): ?RegisteredApplication
    {
        $clientId = $this->clientId($request);

        return $clientId === null ? null : $this->returns->application($clientId);
    }

    public function forget(Request $request): void
    {
        $request->session()->forget(self::SESSION_KEY);
    }

    /** Its client identifier, while the context lasts. */
    public function clientId(Request $request): ?string
    {
        if (! $request->hasSession()) {
            return null;
        }
        $context = $request->session()->get(self::SESSION_KEY);
        if (! is_array($context) || ! is_string($context['client_id'] ?? null)
            || (int) ($context['at'] ?? 0) < now()->getTimestamp() - self::TTL_SECONDS) {
            return null;
        }

        return $this->returns->application($context['client_id']) === null ? null : $context['client_id'];
    }
}
