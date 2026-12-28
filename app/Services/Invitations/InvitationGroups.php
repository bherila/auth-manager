<?php

namespace BWH\AuthManager\Services\Invitations;

use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessGroupService;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

/**
 * The access groups an invitation puts its person in (docs/access-groups.md, "Joining by invitation").
 *
 * Choosing them takes what adding a member to a group takes, an active provider administrator, and
 * whoever chose them last must still be one, with the same credentials, when the person accepts. So
 * an invitation never does more than its chooser could do to an existing account.
 *
 * The person joins inside the transaction that accepts the invitation: unlike roles, which another
 * application applies, membership and the access it gives are this directory's own, so either all of
 * it is committed or none is. A group they can't join is recorded and never stops the acceptance.
 *
 * Locks are taken in one order: the invitation, then the directory, then groups.
 */
final class InvitationGroups
{
    /** The most groups one invitation can name. */
    public const MAX = 50;

    /** Validation of a request's `groups`. Who may send any is decided by {@see choice()}. */
    public const RULES = ['groups' => ['sometimes', 'array', 'list', 'max:'.self::MAX], 'groups.*' => ['integer', 'min:1', 'distinct']];

    public const JOINED = AccessGroupService::JOINED;

    public const ALREADY_MEMBER = AccessGroupService::ALREADY_MEMBER;

    /** An administrator took them out of this default group. */
    public const OPTED_OUT = AccessGroupService::OPTED_OUT;

    public const GROUP_DELETED = 'group_deleted';

    /** Whoever chose the groups is no longer an active administrator, or their credentials changed. */
    public const CHOOSER_NOT_AUTHORIZED = 'chooser_not_authorized';

    /** Someone else held the link, and nothing shows that the person reads mail at the invited address. */
    public const ADDRESS_NOT_PROVEN = 'address_not_proven';

    public const TEST_LOGIN = 'test_login';

    /**
     * Why someone was not put in a group, by outcome: every outcome that leaves them out of it.
     *
     * @i18n
     */
    public const REASONS = [
        self::OPTED_OUT => 'An administrator took them out of it earlier.',
        self::GROUP_DELETED => 'The group was deleted before they accepted.',
        self::CHOOSER_NOT_AUTHORIZED => 'The administrator who chose it can no longer give it.',
        self::ADDRESS_NOT_PROVEN => 'Their email address was not confirmed when they accepted.',
        self::TEST_LOGIN => 'Test logins cannot join a group.',
    ];

    public function __construct(
        private readonly ProviderAdministrators $administrators,
        private readonly AccessGroupService $groups,
        private readonly InvitationAudit $audit,
    ) {}

    /** Whether to offer the choice. {@see choice()} decides. */
    public function mayChoose(User $person): bool
    {
        return $person->canLogin() && $person->hasRole('admin');
    }

    /**
     * What an invitation stores for these groups, chosen now by this person. Locks the directory, so
     * call it inside the transaction that writes the invitation, after locking any invitation.
     *
     * @param  list<int>  $groupIds
     * @return array{access_group_ids: list<int>|null, groups_chosen_by: int|null, groups_chooser_credential_version: int|null}
     *
     * @throws ValidationException when a group no longer exists
     */
    public function choice(Request $request, User $actor, array $groupIds): array
    {
        $chooser = $this->administrators->actor($this->administrators->lockDirectory(), $actor, $request);
        $groupIds = array_values(array_unique($groupIds));
        sort($groupIds);
        if ($groupIds === []) {
            return ['access_group_ids' => null, 'groups_chosen_by' => null, 'groups_chooser_credential_version' => null];
        }
        if (count($groupIds) > self::MAX || AccessGroup::query()->whereKey($groupIds)->sharedLock()->count() !== count($groupIds)) {
            throw ValidationException::withMessages(['groups' => __('One of these groups no longer exists. Reload the page and choose again.')]);
        }

        return ['access_group_ids' => $groupIds, 'groups_chosen_by' => (int) $chooser->getKey(), 'groups_chooser_credential_version' => (int) $chooser->credential_version];
    }

    /**
     * Replace the groups of a pending invitation, whoever sent it, a client application included. Its
     * link, expiry, inviter and roles stay as they are, and nobody is emailed. Whoever saves the
     * groups answers for all of them, so saving the same ones again renews a choice whose chooser left.
     *
     * An acceptance takes the same lock first: it sees all of this change, or this change is refused.
     *
     * @param  list<int>  $groupIds
     *
     * @throws ValidationException
     */
    public function change(Request $request, User $actor, AccessInvitation $invitation, array $groupIds, string $revision): AccessInvitation
    {
        return DB::transaction(function () use ($request, $actor, $invitation, $groupIds, $revision): AccessInvitation {
            $locked = AccessInvitation::query()->lockForUpdate()->findOrFail($invitation->getKey());
            $choice = $this->choice($request, $actor, $groupIds);
            // A sign-up link belongs to the person who asked for it.
            abort_if($locked->forRegistration(), 404);
            $locked->assertEditable('groups', $revision);
            $previous = $locked->groupIds();
            $locked->forceFill($choice)->save();
            if ($locked->wasChanged(array_keys($choice))) {
                $this->audit->record(InvitationAudit::GROUPS_CHANGED, $locked, $request, $actor, metadata: [
                    'access_group_ids' => $locked->groupIds(), 'previous_access_group_ids' => $previous,
                ]);
            }

            return $locked;
        }, 3);
    }

    /** Whether whoever chose the invitation's groups could still give them. */
    public function chooserHolds(AccessInvitation $invitation, ?User $chooser): bool
    {
        return $chooser instanceof User && $this->mayChoose($chooser)
            && (int) $chooser->credential_version === $invitation->groups_chooser_credential_version;
    }

    /**
     * Lock the directory for an acceptance that has groups to join; null when it has none. Call it
     * right after locking the invitation, before the transaction's first ordinary read, which would
     * otherwise fix a snapshot older than changes this lock waited for.
     *
     * @return Collection<int, User>|null
     */
    public function lockFor(AccessInvitation $invitation): ?Collection
    {
        return $invitation->groupIds() === [] ? null : $this->administrators->lockDirectory();
    }

    /**
     * Put the person who accepts in the invitation's groups, and record what became of each. Runs
     * once, inside the acceptance.
     *
     * @param  Collection<int, User>  $directory  from {@see lockFor()}
     */
    public function join(AccessInvitation $invitation, User $person, Collection $directory): void
    {
        $chooser = $directory->first(static fn (User $user): bool => (int) $user->getKey() === $invitation->groups_chosen_by);
        $refusal = match (true) {
            ! $this->chooserHolds($invitation, $chooser) => self::CHOOSER_NOT_AUTHORIZED,
            $person->isTestLogin() => self::TEST_LOGIN,
            // The link reached someone besides its recipient: an application, or a manager whose email
            // failed. Neither may put an account of their own making in the groups.
            $invitation->link_handed_over && $person->email_verified_at === null => self::ADDRESS_NOT_PROVEN,
            default => null,
        };
        $groups = $refusal !== null ? new Collection
            : AccessGroup::query()->whereKey($invitation->groupIds())->orderBy('id')->lockForUpdate()->get()->keyBy('id');
        $outcome = [];
        foreach ($invitation->groupIds() as $id) {
            $group = $groups->get($id);
            $outcome[] = ['id' => $id, 'outcome' => $refusal ?? ($group instanceof AccessGroup
                ? $this->groups->joinInvited($group, $person, $chooser, $invitation) : self::GROUP_DELETED)];
        }
        $invitation->forceFill(['groups_outcome' => $outcome])->save();
        $joined = array_filter($outcome, static fn (array $group): bool => isset(self::REASONS[$group['outcome']])) === [];
        $this->audit->record($joined ? InvitationAudit::GROUPS_JOINED : InvitationAudit::GROUPS_NOT_JOINED, $invitation, null,
            $chooser, $person, $joined, ['access_groups' => $outcome]);
    }
}
