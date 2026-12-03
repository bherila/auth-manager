<?php

namespace BWH\AuthManager\Support;

use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;

/** Explicit authority to create new identities, separate from admission invitations. */
final class ApplicationRegistration
{
    public function applicationFor(PassportClient $client): ?RegisteredApplication
    {
        if (! $client->confidential() || ! (new StaticApplicationClients)->eligible($client)) {
            return null;
        }
        $application = RegisteredApplication::query()->where('enabled', true)
            ->whereHas('clients', fn ($query) => $query->whereKey($client->getKey()))->first();

        return $application instanceof RegisteredApplication && $this->takesSignUps($application) ? $application : null;
    }

    /**
     * Whether people without an account may sign up for the application, through its own pages or
     * the provider's: it is enabled, the operator listed it, and with an active access list, the
     * list allows Everyone.
     */
    public function takesSignUps(RegisteredApplication $application): bool
    {
        $allowed = config('auth-manager.application_registration.applications', []);

        return $application->enabled && is_array($allowed) && in_array($application->key, $allowed, true)
            && app(ApplicationAccessLists::class)->allowsSignUp($application) !== false;
    }
}
