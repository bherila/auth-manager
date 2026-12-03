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
        $allowed = config('auth-manager.application_registration.applications', []);

        if (! $application instanceof RegisteredApplication || ! is_array($allowed) || ! in_array($application->key, $allowed, true)) {
            return null;
        }

        // With an active access list, sign-up also needs the list to allow Everyone.
        return app(ApplicationAccessLists::class)->allowsSignUp($application) === false ? null : $application;
    }
}
