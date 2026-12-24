<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use BWH\AuthManager\Support\ApplicationRegistration;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

/**
 * Sign-up at the provider (docs/application-registration.md, "Sign-up page"), for an application
 * that takes sign-ups ({@see ApplicationRegistration::takesSignUps()}).
 *
 * Someone without an account gives an address and gets a sign-up link there: opening it proves the
 * address, and the account is created from it ({@see AccessInvitationService::createForRegistration()}).
 * Someone already signed in joins with this account at once. Either way the person is admitted
 * with source `registration`, which is what an application that creates accounts at first sign-in
 * reads. A deny on the application's list still wins.
 */
final class ApplicationSignUp
{
    public const EVENT_JOINED = 'application_sign_up_joined';

    public function __construct(
        private readonly ApplicationRegistration $registration,
        private readonly AccessInvitationService $invitations,
        private readonly ApplicationAccessLists $lists,
        private readonly OAuthClientGrantService $grants,
    ) {}

    /** The enabled application by key, while it takes sign-ups. */
    public function application(string $key): ?RegisteredApplication
    {
        $application = RegisteredApplication::query()->where('key', $key)->where('enabled', true)->first();

        return $application instanceof RegisteredApplication && $this->registration->takesSignUps($application) ? $application : null;
    }

    /**
     * Email a sign-up link to the address. The answer is the same whether or not the address has
     * an account: the link decides, when it is opened.
     *
     * @return bool whether the email was sent
     *
     * @throws ValidationException
     */
    public function request(Request $request, RegisteredApplication $application, string $email): bool
    {
        if (! AccessInvitationService::mailDelivers()) {
            throw ValidationException::withMessages(['email' => __('Email is not available right now, so sign-up cannot continue. Try again later.')]);
        }

        return $this->invitations->createForRegistration($request, $application, $email)->sent;
    }

    /** Whether the person can already sign in to the application. */
    public function joined(User $person, RegisteredApplication $application): bool
    {
        $clientIds = $this->lists->clientIds($application);

        return $clientIds !== [] && DB::table('oauth_client_grants')->where('subject', (string) $person->getKey())
            ->whereIn('oauth_client_id', $clientIds)->exists();
    }

    /**
     * Admit the signed-in person to the application's clients, as a sign-up.
     *
     * @return bool whether they can now sign in to it
     */
    public function join(Request $request, User $person, RegisteredApplication $application): bool
    {
        if (! $person->canLogin() || $person->isTestLogin()) {
            return false;
        }
        $clientIds = $this->lists->clientIds($application);
        DB::transaction(function () use ($person, $clientIds): void {
            foreach ($clientIds as $clientId) {
                $this->grants->grant((string) $person->getKey(), $clientId, ApplicationAccessEntry::SOURCE_REGISTRATION, (int) $person->getKey());
            }
        });
        $joined = $this->joined($person, $application);
        AuthAuditLog::create([
            'user_id' => $person->getKey(),
            'acting_user_id' => $person->getKey(),
            'event' => self::EVENT_JOINED,
            'auth_method' => 'session',
            'succeeded' => $joined,
            'ip_address' => ClientIp::resolve($request),
            'user_agent' => $request->userAgent(),
            'session_id' => $request->hasSession() ? $request->session()->getId() : null,
            'metadata' => ['registered_application_id' => $application->getKey(), 'registered_application_key' => $application->key],
        ]);

        return $joined;
    }
}
