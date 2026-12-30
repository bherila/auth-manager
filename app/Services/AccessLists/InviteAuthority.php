<?php

namespace BWH\AuthManager\Services\AccessLists;

use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationInviteAllowance;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\ApplicationInvitations;
use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Collection;

/**
 * Who may invite people to an application (docs/application-access-lists.md, "Inviting").
 *
 * The rules are in force only for an application whose access list has at least one `invite`
 * entry; until then invitations follow the operator's invitation settings. In force, the
 * inviter needs access to the application, an `invite` allow and no `invite` deny, evaluated
 * like access (deny wins), and,
 * when they have an allowance (or the application gives every inviter one), an unexpired one
 * with an invitation left. A provider administrator inviting from the provider's own pages is
 * an administrator decision and is not limited.
 */
class InviteAuthority
{
    public function __construct(
        private readonly ApplicationAccessLists $lists,
        private readonly ApplicationInvitations $applicationInvitations,
    ) {}

    public function inForce(RegisteredApplication $application): bool
    {
        return ApplicationAccessEntry::query()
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
     * Check and spend one or more of the inviter's invitations. Call inside the transaction that
     * creates the invitation, so a refusal or a later failure spends nothing. A replacement (a
     * new invitation that supersedes the inviter's own pending one to the same address) is
     * checked but spends nothing.
     *
     * Record the answer on what it paid for, so {@see settle()} gives it back to the right person.
     *
     * @return array{allowance_subject: ?int, allowance_expires_at: ?CarbonImmutable, allowance_settled_at: ?CarbonImmutable} who paid; settled at once when nothing was spent
     *
     * @throws InviteRefused
     */
    public function spend(User $inviter, RegisteredApplication $application, bool $administrator, bool $replacement = false, int $places = 1, bool $requireRules = false): array
    {
        $nothing = ['allowance_subject' => null, 'allowance_expires_at' => null, 'allowance_settled_at' => CarbonImmutable::now()];
        if ($places < 1) {
            throw new \InvalidArgumentException('A reservation requires a positive number of places.');
        }
        if ($administrator || ! $this->inForce($application)) {
            if ($requireRules) {
                throw new InviteRefused(InviteRefused::NOT_PERMITTED, __('You may not invite people to this application.'));
            }

            return $nothing;
        }
        // Someone who cannot sign in to the application cannot invite to it, whatever an application still holding their session asks.
        if (! $this->lists->allows($inviter, $application) || ! $this->lists->allows($inviter, $application, ApplicationAccessEntry::VERB_INVITE)) {
            throw new InviteRefused(InviteRefused::NOT_PERMITTED, __('You may not invite people to this application.'));
        }
        $allowance = $this->allowance($inviter, $application, lock: true, create: true);
        if ($allowance === null) {
            return $nothing;
        }
        if ($allowance->expired()) {
            throw new InviteRefused(InviteRefused::ALLOWANCE_EXPIRED, __('Your invitations for this application have expired.'));
        }
        if ($replacement) {
            return $nothing;
        }
        if ($allowance->remaining < $places) {
            throw new InviteRefused(InviteRefused::ALLOWANCE_SPENT, __('You have no invitations left for this application.'));
        }
        $allowance->forceFill(['remaining' => $allowance->remaining - $places])->save();

        return ['allowance_subject' => (int) $inviter->getKey(), 'allowance_expires_at' => $allowance->expires_at, 'allowance_settled_at' => null];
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

    /**
     * Whether a code still admits people for its owner: they can sign in and may invite. A code
     * without an owner is the application's own; a personal one whose owner is gone admits nobody.
     * A personal one was made through the application, so it also stops when the operator turns the
     * application's invitations off.
     */
    public function ownerPermits(ApplicationInviteCode $code, RegisteredApplication $application): bool
    {
        if ($code->personal && ! $this->applicationInvitations->listedFor($application->key)) {
            return false;
        }
        if ($code->owner === null) {
            return ! $code->personal;
        }
        $owner = User::query()->find($code->owner);

        return $owner instanceof User && $owner->canLogin() && $this->permits($owner, $application);
    }

    /**
     * An invitation or code that will admit nobody gives back the invitation it spent, once, to
     * whoever paid: not when nothing was spent, nor when what they spent would have expired by now.
     * Call it with the row locked, in the transaction that ends it.
     *
     * An invitation with neither a payer nor a settled time was sent by a release that did not
     * record them: it is given back as that release did, to its inviter if they have an allowance.
     *
     * @return bool whether an invitation was given back
     */
    public function settle(AccessInvitation|ApplicationInviteCode $spentOn, RegisteredApplication $application): bool
    {
        $payer = $spentOn->allowance_subject ?? ($spentOn instanceof AccessInvitation ? $this->unrecordedPayer($spentOn, $application) : null);
        if ($payer === null || $spentOn->allowance_settled_at !== null) {
            return false;
        }
        $spentOn->forceFill(['allowance_subject' => $payer, 'allowance_settled_at' => now()])->save();
        if ($spentOn->allowance_expires_at?->isPast() === true) {
            return false;
        }
        $allowance = ApplicationInviteAllowance::query()
            ->where('registered_application_id', $application->getKey())
            ->where('subject', $payer)
            ->lockForUpdate()
            ->first();
        if ($allowance === null || $allowance->expired()) {
            return false;
        }
        $unused = $spentOn instanceof ApplicationInviteCode ? $spentOn->max_uses - $spentOn->uses : 1;
        if ($unused <= 0) {
            return false;
        }
        $allowance->increment('remaining', $unused);

        return true;
    }

    private function unrecordedPayer(AccessInvitation $invitation, RegisteredApplication $application): ?int
    {
        $inviter = User::withTrashed()->find($invitation->inviter_id);
        // A code's invitation spends the code, and an administrator's own pages spend nothing.
        if ($invitation->fromCode() || ! $inviter instanceof User || ! $this->inForce($application)
            || ($invitation->requesting_client_id === null && $inviter->hasRole('admin'))) {
            return null;
        }

        return (int) $inviter->getKey();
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
