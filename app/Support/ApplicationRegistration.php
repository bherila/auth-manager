<?php

namespace BWH\AuthManager\Support;

use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;

/** Whether an application takes sign-ups on the provider's sign-up page, separate from admission invitations. */
final class ApplicationRegistration
{
    /**
     * Whether people without an account may sign up for the application on the provider's sign-up
     * page: it is enabled, the operator listed it, and with an active access list, the list allows
     * Everyone.
     */
    public function takesSignUps(RegisteredApplication $application): bool
    {
        $allowed = config('auth-manager.application_registration.applications', []);

        return $application->enabled && is_array($allowed) && in_array($application->key, $allowed, true)
            && app(ApplicationAccessLists::class)->allowsSignUp($application) !== false;
    }

    /**
     * The applications the sign-in page offers sign-up for. A sign-in started for an application
     * offers that one, if it takes sign-ups. Otherwise, a direct visit to this provider, every
     * application that takes sign-ups is offered, by name.
     *
     * @return list<RegisteredApplication>
     */
    public function offeredOnSignIn(?RegisteredApplication $signingInTo): array
    {
        if ($signingInTo !== null) {
            return $this->takesSignUps($signingInTo) ? [$signingInTo] : [];
        }
        $allowed = config('auth-manager.application_registration.applications', []);
        if (! is_array($allowed) || $allowed === []) {
            return [];
        }

        return RegisteredApplication::query()->where('enabled', true)->whereIn('key', $allowed)->orderBy('name')->get()
            ->filter(fn (RegisteredApplication $application): bool => $this->takesSignUps($application))
            ->values()->all();
    }
}
