<?php

namespace BWH\AuthManager\Services\AccessLists;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationInviteAllowance;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use Illuminate\Database\Eloquent\Collection;

/**
 * Who may invite people to an application (docs/application-access-lists.md, "Inviting").
 *
 * The rules are in force only for an application whose access list is active and has at least
 * one `invite` entry; until then invitations follow the rules they always had. In force, the
 * inviter needs access to the application, an `invite` allow and no `invite` deny, evaluated
 * like access (deny wins), and,
 * when they have an allowance (or the application gives every inviter one), an unexpired one
 * with an invitation left. A provider administrator inviting from the provider's own pages is
 * an administrator decision and is not limited.
 */
class InviteAuthority
{
    public function __construct(private readonly ApplicationAccessLists $lists) {}

    public function inForce(RegisteredApplication $application): bool
    {
        return $application->hasActiveAccessList()
            && ApplicationAccessEntry::query()
                ->where('registered_application_id', $application->getKey())
                ->where('verb', ApplicationAccessEntry::VERB_INVITE)
                ->exists();
    }

    /**
     * Whether this person may invite now, and why. Reads only: an allowance the application's
     * default would create is reported as that default.
     *
     * @return array{in_force: bool, allowed: bool, error: ?string, has_access: bool, deciding: Collection<int, ApplicationAccessEntry>, allowance: ?array{remaining: int, expires_at: ?string, from_default: bool}}
     */
    public function explain(User $inviter, RegisteredApplication $application): array
    {
        if (! $this->inForce($application)) {
            return ['in_force' => false, 'allowed' => true, 'error' => null, 'has_access' => true, 'deciding' => new Collection, 'allowance' => null];
        }
        $explanation = $this->lists->explain($inviter, $application, ApplicationAccessEntry::VERB_INVITE);
        $hasAccess = $this->lists->allows($inviter, $application);
        $allowance = $this->allowance($inviter, $application, lock: false);
        $summary = $allowance === null
            ? ($application->default_invite_allowance === null ? null : ['remaining' => (int) $application->default_invite_allowance, 'expires_at' => null, 'from_default' => true])
            : ['remaining' => $allowance->remaining, 'expires_at' => $allowance->expires_at?->toIso8601String(), 'from_default' => false];
        $error = match (true) {
            ! $explanation['allowed'] || ! $hasAccess => InviteRefused::NOT_PERMITTED,
            $allowance?->expired() === true => InviteRefused::ALLOWANCE_EXPIRED,
            $summary !== null && $summary['remaining'] < 1 => InviteRefused::ALLOWANCE_SPENT,
            default => null,
        };

        return ['in_force' => true, 'allowed' => $error === null, 'error' => $error, 'has_access' => $hasAccess, 'deciding' => $explanation['deciding'], 'allowance' => $summary];
    }

    /**
     * Check, and spend one of, the inviter's invitations. Call inside the transaction that
     * creates the invitation, so a refusal or a later failure spends nothing. A replacement (a
     * new invitation that supersedes the inviter's own pending one to the same address) is
     * checked but spends nothing.
     *
     * @throws InviteRefused
     */
    public function spend(User $inviter, RegisteredApplication $application, bool $administrator, bool $replacement = false): void
    {
        if ($administrator || ! $this->inForce($application)) {
            return;
        }
        // Someone who cannot sign in to the application cannot invite to it, whatever an application still holding their session asks.
        if (! $this->lists->allows($inviter, $application) || ! $this->lists->allows($inviter, $application, ApplicationAccessEntry::VERB_INVITE)) {
            throw new InviteRefused(InviteRefused::NOT_PERMITTED, 'You may not invite people to this application.');
        }
        $allowance = $this->allowance($inviter, $application, lock: true, create: true);
        if ($allowance === null) {
            return;
        }
        if ($allowance->expired()) {
            throw new InviteRefused(InviteRefused::ALLOWANCE_EXPIRED, 'Your invitations for this application have expired.');
        }
        if ($replacement) {
            return;
        }
        if ($allowance->remaining < 1) {
            throw new InviteRefused(InviteRefused::ALLOWANCE_SPENT, 'You have no invitations left for this application.');
        }
        $allowance->forceFill(['remaining' => $allowance->remaining - 1])->save();
    }

    /**
     * Whether the entries let this person invite, allowance aside: an invite code they own admits
     * people only while they may.
     */
    public function permits(User $inviter, RegisteredApplication $application): bool
    {
        return ! $this->inForce($application)
            || ($this->lists->allows($inviter, $application) && $this->lists->allows($inviter, $application, ApplicationAccessEntry::VERB_INVITE));
    }

    /** Give back the invitation a revoked, never-accepted invitation spent, if its inviter has an allowance. */
    public function refund(int $inviterId, RegisteredApplication $application): void
    {
        if (! $this->inForce($application)) {
            return;
        }
        ApplicationInviteAllowance::query()
            ->where('registered_application_id', $application->getKey())
            ->where('subject', $inviterId)
            ->lockForUpdate()
            ->first()
            ?->increment('remaining');
    }

    private function allowance(User $inviter, RegisteredApplication $application, bool $lock, bool $create = false): ?ApplicationInviteAllowance
    {
        $query = fn () => ApplicationInviteAllowance::query()
            ->where('registered_application_id', $application->getKey())
            ->where('subject', $inviter->getKey())
            ->when($lock, fn ($query) => $query->lockForUpdate())
            ->first();
        $allowance = $query();
        if ($allowance === null && $create && $application->default_invite_allowance !== null) {
            ApplicationInviteAllowance::query()->insertOrIgnore([
                'registered_application_id' => $application->getKey(),
                'subject' => $inviter->getKey(),
                'remaining' => (int) $application->default_invite_allowance,
                'expires_at' => null,
                'issued_by' => null,
                'created_at' => now(),
                'updated_at' => now(),
            ]);
            $allowance = $query();
        }

        return $allowance;
    }
}
