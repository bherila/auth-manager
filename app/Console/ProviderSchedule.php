<?php

namespace BWH\AuthManager\Console;

use BWH\Auth\OAuth\DelegatedAccess\DatabaseNonceStore;
use BWH\AuthManager\Models\InvitationAcceptanceCode;
use BWH\AuthManager\Models\TestLoginTicket;
use BWH\AuthManager\Models\TrustedDevice;
use BWH\AuthManager\Services\ApiAuthorization\AgentCredentials;
use BWH\AuthManager\Services\ApiAuthorization\PersonalTokens;
use Closure;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/** The provider's scheduled work, on a standalone deployment's scheduler or a host's. */
final class ProviderSchedule
{
    /** @param (Closure(Closure(): mixed): mixed)|null $within runs each in-process task, e.g. inside the embedded context */
    public static function define(Schedule $schedule, ?Closure $within = null): void
    {
        $within ??= static fn (Closure $task): mixed => $task();

        $schedule->call(static fn () => $within(static function (): void {
            if (Schema::hasTable('api_agents')) {
                AgentCredentials::prune();
            }
            if (Schema::hasTable('api_personal_tokens')) {
                PersonalTokens::prune();
            }
        }))->name('auth-manager:prune-api-agents')->hourly()->withoutOverlapping();

        $schedule->command('identities:purge-tombstones')
            ->hourly()
            ->withoutOverlapping();

        // The off-box audit copy a restore reapplies changes from (docs/recovery.md), only once
        // a destination is configured.
        if (is_string(config('auth-manager.recovery.audit_export.disk')) && config('auth-manager.recovery.audit_export.disk') !== '') {
            $schedule->command('auth-manager:audit-export')->hourly()->withoutOverlapping();
        }

        // Always registered: each does nothing until its number of days is set (docs/audit-log.md).
        $schedule->command('auth-manager:prune-audit-log')->daily()->withoutOverlapping();
        $schedule->command('auth-manager:anonymize-audit-log')->daily()->withoutOverlapping();

        // Does nothing until an application returns expired invitations (docs/application-access-lists.md).
        $schedule->command('auth-manager:return-expired-invites')->hourly()->withoutOverlapping();

        // Some upstreams' client secrets expire (docs/federation.md): warn while there is time.
        if (config('auth-manager.federation.enabled') === true) {
            $schedule->command('auth-manager:federation-secret-expiry')->dailyAt('09:10')->withoutOverlapping();
        }

        // Expiry is enforced by the model immediately; this revokes residual
        // credentials and marks a bounded batch disabled if the scheduler runs.
        $schedule->command('auth-manager:test-logins expire')->everyMinute()->withoutOverlapping();

        // Impersonation deadlines are enforced on every use; this records each expiry once.
        if ((array) config('auth-manager.impersonation.applications', []) !== []) {
            $schedule->command('auth-manager:impersonations-expire')->everyMinute()->withoutOverlapping();
        }

        $schedule->call(static fn () => $within(static fn () => TestLoginTicket::query()->where('expires_at', '<', now('UTC')->subDay())->delete()))
            ->name('test-login-tickets:prune')->hourly()->withoutOverlapping();

        // Used actor assertion ids outlive their assertions by seconds; only expired ones are removed.
        $schedule->call(static fn () => $within(static function (): void {
            if (Schema::connection(config('application-invitations.nonce_connection'))->hasTable(DatabaseNonceStore::TABLE)) {
                (new DatabaseNonceStore(DB::connection(config('application-invitations.nonce_connection'))))->pruneExpired();
            }
        }))->name('application-invitations:prune-nonces')->hourly()->withoutOverlapping();

        // Invitation acceptance codes live minutes; expired ones, used or not, are removed.
        $schedule->call(static fn () => $within(static fn () => InvitationAcceptanceCode::pruneExpired()))
            ->name('application-invitations:prune-codes')->hourly()->withoutOverlapping();

        // Expired, from an earlier credential version, or all of them with the setting off.
        $schedule->call(static fn () => $within(static fn () => TrustedDevice::pruneUnusable()))
            ->name('trusted-devices:prune')->hourly()->withoutOverlapping();

        // Self-registered OAuth clients nobody used for OAUTH_DYNAMIC_CLIENT_RETENTION_DAYS and that hold
        // nothing live. A client an administrator or the catalog created is never pruned.
        // Returning false marks the scheduled task failed, for example for a retention out of range.
        $schedule->call(static fn () => $within(static fn (): bool => Artisan::call('bherila-auth:prune-dynamic-clients') === 0))
            ->name('auth-manager:prune-dynamic-clients')->daily()->withoutOverlapping();

        // Revoked tokens and codes, and expired ones once nothing reads their rows. An access token
        // whose refresh token still works is kept.
        $schedule->call(static fn () => $within(static fn (): bool => Artisan::call('passport:purge', ['--hours' => self::expiredTokenHours()]) === 0))
            ->name('auth-manager:purge-tokens')->dailyAt('00:30')->withoutOverlapping();
    }

    /**
     * How long an expired token's row is kept: a week, or longer where a profile-refresh credential,
     * which is checked against the row of the sign-in it came from, outlives that
     * (docs/identity-profile-refresh.md).
     */
    private static function expiredTokenHours(): int
    {
        return 24 * max(7, 1 + (int) config('auth-manager.reconciliation.profile_refresh_days', 0));
    }
}
