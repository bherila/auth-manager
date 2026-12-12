<?php

namespace BWH\AuthManager\Listeners;

use BWH\Auth\Models\TwoFactorAttempt;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\SuspiciousSignInLockdown;

/**
 * Runs {@see SuspiciousSignInLockdown} when the shared sign-in library reports that a mailbox
 * owner flagged an emailed code as "this wasn't me" (`BWH\Auth\Events\TwoFactorReportedSuspicious`).
 * The event is read by property so this listener does not need the event class loaded: it is
 * registered by name and simply never fires against a library that does not dispatch it.
 */
final class LockDownReportedAccount
{
    public function __construct(private readonly SuspiciousSignInLockdown $lockdown) {}

    public function handle(object $event): void
    {
        $user = $event->user ?? null;
        $attempt = $event->attempt ?? null;
        if (! $user instanceof User || ! $attempt instanceof TwoFactorAttempt) {
            return;
        }

        $this->lockdown->lockDown(request(), $user, $attempt);
    }
}
