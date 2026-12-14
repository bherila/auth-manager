<?php

namespace BWH\AuthManager\Support;

use BWH\Auth\OAuth\DelegatedAccess\DelegatedAccessException;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;

/**
 * Who may use delegated administration here, per application and operation.
 *
 * A provider-side restriction in addition to each application's own
 * authorization, never a substitute for it: the application still decides what
 * the actor may see and change. Denied unless granted, by the application's
 * access list (docs/application-access-lists.md), evaluated like sign-in: any
 * matching deny refuses, otherwise any matching allow grants.
 *
 * - `view`: read the application's access pages;
 * - `manage`: read and change access there (includes view);
 * - `directory`: browse the people who can sign in to the application when
 *   choosing whom to provision. Needs `manage` too. Kept separate because it
 *   discloses grant holders across every workspace, which a workspace-scoped
 *   administrator must not see; without it, people are named by exact email.
 * - `invite_roles`: invite someone by email to the application, with access
 *   the invitation applies when they accept. Needs `manage` too, because
 *   acceptance applies the roles as the inviter. Kept separate because an
 *   invitation can create a provider account, which managing existing access
 *   never does.
 *
 * These are narrow delegated-administration permissions, not provider
 * administration: a workspace administrator needs no other provider role. Until
 * 2026-12 they were the roles `access-view:`, `access-manage:`,
 * `access-directory:` and `access-invite:<application>`; a migration moved
 * every holder onto the lists, and the roles are no longer read.
 */
class DelegatedAccessPermissions
{
    public function __construct(private readonly ApplicationAccessLists $lists) {}

    public function canView(User $user, string $application): bool
    {
        return $this->canManage($user, $application) || $this->holds($user, ApplicationAccessEntry::VERB_VIEW, $application);
    }

    public function canManage(User $user, string $application): bool
    {
        return $this->holds($user, ApplicationAccessEntry::VERB_MANAGE, $application);
    }

    public function canBrowseDirectory(User $user, string $application): bool
    {
        return $this->canManage($user, $application) && $this->holds($user, ApplicationAccessEntry::VERB_DIRECTORY, $application);
    }

    /**
     * May invite people to this application: `invite_roles` and `manage` for it.
     *
     * Whether invitations are switched on is {@see invitationsEnabled()}; whether the actor can
     * write right now (a current grant, writes enabled, a recent confirmation) is the transport's.
     */
    public function canInvite(User $user, string $application): bool
    {
        return $this->canManage($user, $application) && $this->holds($user, ApplicationAccessEntry::VERB_INVITE_ROLES, $application);
    }

    /**
     * May see this application's invitations: `view` or `manage` for it, the same as the access
     * page that lists them. `invite_roles` alone reaches nothing: inviting needs manage.
     */
    public function canSeeInvitations(User $user, string $application): bool
    {
        return $this->canView($user, $application);
    }

    public function invitationsEnabled(): bool
    {
        return (bool) config('delegated-access.invitations.enabled', false);
    }

    /**
     * Writes for this application are switched on here, not only globally, and it is signed with
     * its own key. This provider then never signs its writes with a key another application
     * holds; the application must also stop trusting the instance-wide public key, or a holder of
     * that private key can still mint writes it accepts.
     */
    public function writesEnabled(string $application): bool
    {
        $applications = config('delegated-access.writes_applications', []);
        if (! (bool) config('delegated-access.writes_enabled', false)
            || ! is_array($applications) || ! in_array($application, $applications, true)) {
            return false;
        }

        try {
            return app(DelegatedAccessKeys::class)->own($application) !== null;
        } catch (DelegatedAccessException) {
            return false;
        }
    }

    /** The application's access list allows this verb to this person. An unregistered application allows nothing. */
    private function holds(User $user, string $verb, string $application): bool
    {
        $registered = RegisteredApplication::query()->where('key', $application)->first();

        return $registered instanceof RegisteredApplication && $this->lists->allows($user, $registered, $verb);
    }
}
