<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

/**
 * Groups grant applications to their members, and nothing else: no roles, no application
 * permissions. A group's applications are expanded into the per-person `oauth_client_grants`
 * rows that sign-in already checks, so a change here takes effect exactly as a direct grant
 * or revocation would. A person keeps an application while a direct grant or any of their
 * groups still grants it; when the last one goes, their grant is removed and its tokens are
 * revoked.
 *
 * Every change holds the directory lock that direct grant changes take, so the two never
 * interleave.
 *
 * For an application with an active access list (docs/application-access-lists.md) a group
 * reaches it through a group entry on the list, not through `access_group_clients`: linking
 * such an application here writes that entry, and every membership change recomputes the
 * applications whose lists name the group.
 *
 * A group may contain other groups ({@see AccessGroupHierarchy}): their members are its members,
 * at any depth, so a membership or nesting change recomputes every application reachable through
 * the group and the groups that contain it. A nesting that would make a group contain itself is
 * refused.
 */
class AccessGroupService
{
    public const EVENT_GROUP_CREATED = 'access_group_created';

    public const EVENT_GROUP_UPDATED = 'access_group_updated';

    public const EVENT_GROUP_DELETED = 'access_group_deleted';

    public const EVENT_MEMBER_ADDED = 'access_group_member_added';

    public const EVENT_MEMBER_REMOVED = 'access_group_member_removed';

    public const EVENT_CLIENT_ADDED = 'access_group_client_added';

    public const EVENT_CLIENT_REMOVED = 'access_group_client_removed';

    public const EVENT_AUTO_JOIN_CHANGED = 'access_group_auto_join_changed';

    public const EVENT_GROUP_NESTED = 'access_group_nested';

    public const EVENT_GROUP_UNNESTED = 'access_group_unnested';

    /** How a person came to join a default group, recorded on the membership audit row. */
    public const JOINED_BY_DIRECTORY_ADMIN = 'directory_admin';

    public const JOINED_BY_INVITATION = 'invitation';

    public const JOINED_BY_APPLICATION_REGISTRATION = 'application_registration';

    public const JOINED_BY_BACKFILL = 'backfill';

    public function __construct(
        private readonly OAuthClientGrantService $grants,
        private readonly ProviderAdministrators $administrators,
        private readonly DirectoryAdminAuditLogger $audit,
        private readonly ApplicationAccessLists $lists,
        private readonly AccessGroupHierarchy $hierarchy,
    ) {}

    public function create(Request $request, User $actor, string $name, ?string $description): AccessGroup
    {
        return DB::transaction(function () use ($request, $actor, $name, $description): AccessGroup {
            $this->administrators->actor($this->administrators->lockDirectory(), $actor, $request);
            $this->assertNameAvailable($name);
            $group = AccessGroup::query()->create(['name' => $name, 'description' => $description]);
            $this->recordGroup($request, $actor, self::EVENT_GROUP_CREATED, $group);

            return $group;
        }, 3);
    }

    public function update(Request $request, User $actor, AccessGroup $group, string $name, ?string $description): AccessGroup
    {
        return DB::transaction(function () use ($request, $actor, $group, $name, $description): AccessGroup {
            $this->administrators->actor($this->administrators->lockDirectory(), $actor, $request);
            $locked = $this->lockGroup($group);
            if ($locked->name !== $name) {
                $this->assertNameAvailable($name, $locked);
            }
            $previous = ['name' => $locked->name, 'description' => $locked->description];
            $locked->forceFill(['name' => $name, 'description' => $description]);
            if ($locked->isDirty()) {
                $locked->save();
                $this->recordGroup($request, $actor, self::EVENT_GROUP_UPDATED, $locked, ['previous' => $previous]);
            }

            return $locked;
        }, 3);
    }

    /** Delete the group. Members lose each application nothing else still grants them. */
    public function delete(Request $request, User $actor, AccessGroup $group): void
    {
        DB::transaction(function () use ($request, $actor, $group): void {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request);
            $locked = $this->lockGroup($group);
            // Everyone in the group, through nested groups too, loses what it and the groups
            // containing it gave them, unless something else still does.
            $subjects = $this->effectiveMemberSubjects($locked);
            $clientIds = $this->reachableClientIds($locked);
            $governed = $this->lists->governedByGroup((int) $locked->getKey());
            // Explicit, not left to the foreign-key cascade, so reconciliation below never
            // sees the group's rows on a connection that does not enforce foreign keys.
            DB::table('access_group_nestings')->where('access_group_id', $locked->getKey())->orWhere('member_group_id', $locked->getKey())->delete();
            DB::table('access_group_members')->where('access_group_id', $locked->getKey())->delete();
            DB::table('access_group_clients')->where('access_group_id', $locked->getKey())->delete();
            ApplicationAccessEntry::query()->where('access_group_id', $locked->getKey())->delete();
            $locked->delete();

            $revoked = [];
            foreach ($subjects as $subject) {
                foreach ($clientIds as $clientId) {
                    if ($this->grants->reconcile($subject, $clientId) === 'revoked') {
                        $revoked[$subject][] = $clientId;
                    }
                }
                foreach ($governed as $application) {
                    $revoked[$subject] = [...($revoked[$subject] ?? []), ...$this->lists->reconcilePerson($subject, $application)['revoked']];
                }
            }
            $revoked = array_filter($revoked);
            foreach ($revoked as $subject => $removed) {
                $this->recordPerson($request, $actor, $users, (string) $subject, DirectoryAdminService::EVENT_CLIENT_REVOKED, $locked, ['oauth_client_ids' => $removed]);
            }
            $this->recordGroup($request, $actor, self::EVENT_GROUP_DELETED, $locked, [
                'member_subjects' => $subjects,
                'oauth_client_ids' => $clientIds,
            ]);
        }, 3);
    }

    public function addMember(Request $request, User $actor, AccessGroup $group, User $target): AccessGroup
    {
        return DB::transaction(function () use ($request, $actor, $group, $target): AccessGroup {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request);
            $person = $this->administrators->target($users, $target);
            if ($person->isTestLogin()) {
                throw ValidationException::withMessages(['user' => 'Test logins are granted applications individually and cannot join a group.']);
            }
            $locked = $this->lockGroup($group);
            $added = DB::table('access_group_members')->insertOrIgnore([
                'access_group_id' => $locked->getKey(),
                'subject' => $person->getKey(),
                'created_at' => now(),
                'updated_at' => now(),
            ]) === 1;
            // Adding a person back undoes an opt-out, whether or not they were already a member.
            DB::table('access_group_opt_outs')
                ->where('access_group_id', $locked->getKey())
                ->where('subject', $person->getKey())
                ->delete();
            if (! $added) {
                return $locked;
            }

            $granted = [];
            foreach ($this->reachableClientIds($locked) as $clientId) {
                if ($this->grants->reconcile((string) $person->getKey(), $clientId) === 'granted') {
                    $granted[] = $clientId;
                }
            }
            array_push($granted, ...$this->reconcileGoverned($locked, (string) $person->getKey())['granted']);
            $this->audit->record($request, $actor, $person, self::EVENT_MEMBER_ADDED, [
                'access_group_id' => $locked->getKey(),
                'access_group_name' => $locked->name,
                'granted_oauth_client_ids' => $granted,
            ]);

            return $locked;
        }, 3);
    }

    public function removeMember(Request $request, User $actor, AccessGroup $group, User $target): AccessGroup
    {
        return DB::transaction(function () use ($request, $actor, $group, $target): AccessGroup {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request);
            $person = $this->administrators->target($users, $target);
            $locked = $this->lockGroup($group);
            $removed = DB::table('access_group_members')
                ->where('access_group_id', $locked->getKey())
                ->where('subject', $person->getKey())
                ->delete() === 1;
            if (! $removed) {
                return $locked;
            }
            // Taking someone out of a default group is a decision about them: a backfill must
            // never put them back. Adding them again clears it.
            if ($locked->auto_join) {
                DB::table('access_group_opt_outs')->insertOrIgnore([
                    'access_group_id' => $locked->getKey(),
                    'subject' => $person->getKey(),
                    'created_at' => now(),
                    'updated_at' => now(),
                ]);
            }

            $revoked = [];
            foreach ($this->reachableClientIds($locked) as $clientId) {
                if ($this->grants->reconcile((string) $person->getKey(), $clientId) === 'revoked') {
                    $revoked[] = $clientId;
                }
            }
            array_push($revoked, ...$this->reconcileGoverned($locked, (string) $person->getKey())['revoked']);
            $this->audit->record($request, $actor, $person, self::EVENT_MEMBER_REMOVED, [
                'access_group_id' => $locked->getKey(),
                'access_group_name' => $locked->name,
                'revoked_oauth_client_ids' => $revoked,
                'opted_out_of_default' => (bool) $locked->auto_join,
            ]);

            return $locked;
        }, 3);
    }

    /**
     * Mark a group as default access, or stop. Turning it on adds nobody who already has an
     * account: an operator brings existing people in deliberately with backfill().
     */
    public function setAutoJoin(Request $request, User $actor, AccessGroup $group, bool $autoJoin): AccessGroup
    {
        return DB::transaction(function () use ($request, $actor, $group, $autoJoin): AccessGroup {
            $this->administrators->actor($this->administrators->lockDirectory(), $actor, $request);
            $locked = $this->lockGroup($group);
            if ((bool) $locked->auto_join === $autoJoin) {
                return $locked;
            }
            $locked->forceFill(['auto_join' => $autoJoin])->save();
            $this->recordGroup($request, $actor, self::EVENT_AUTO_JOIN_CHANGED, $locked, ['auto_join' => $autoJoin]);

            return $locked;
        }, 3);
    }

    /**
     * Join a newly created account to every default group, inside the transaction that created
     * it. Locking each default group first serializes this with a change to that group's
     * applications, so the new member holds every application the group grants when the
     * transaction commits. Test logins never join groups.
     *
     * @param  self::JOINED_BY_*  $via
     * @return list<int> the groups joined
     */
    public function joinDefaultGroups(User $person, string $via): array
    {
        if ($person->isTestLogin()) {
            return [];
        }

        return DB::transaction(function () use ($person, $via): array {
            $joined = [];
            foreach (AccessGroup::query()->where('auto_join', true)->orderBy('id')->lockForUpdate()->get() as $group) {
                if ($this->join($group, $person, $via)) {
                    $joined[] = (int) $group->getKey();
                }
            }
            // A new account is one of All users: every list that allows All users now allows it.
            foreach ($this->lists->governed() as $application) {
                $this->lists->reconcilePerson((string) $person->getKey(), $application);
            }

            return $joined;
        });
    }

    /**
     * Bring every existing account into a default group, except deleted accounts, test logins,
     * current members and anyone an administrator took out of it. Without $apply nothing is
     * written: the result says how many people would join and how many would gain each
     * application they do not already hold.
     *
     * @return array{people:int, applications:array<string,int>}
     */
    public function backfill(AccessGroup $group, bool $apply): array
    {
        return DB::transaction(function () use ($group, $apply): array {
            $users = $this->administrators->lockDirectory();
            $locked = $this->lockGroup($group);
            if (! $locked->auto_join) {
                throw ValidationException::withMessages(['group' => 'Only a group that new accounts join automatically can be backfilled.']);
            }
            $excluded = DB::table('access_group_members')->where('access_group_id', $locked->getKey())->pluck('subject')
                ->merge(DB::table('access_group_opt_outs')->where('access_group_id', $locked->getKey())->pluck('subject'))
                ->map(static fn (mixed $subject): int => (int) $subject)
                ->flip();
            $eligible = $users->filter(static fn (User $user): bool => ! $user->trashed() && ! $user->isTestLogin()
                && ! $excluded->has((int) $user->getKey()))->values();
            $clientIds = $this->reachableClientIds($locked, current: true);
            $held = DB::table('oauth_client_grants')
                ->whereIn('subject', $eligible->map(static fn (User $user): int => (int) $user->getKey())->all())
                ->whereIn('oauth_client_id', $clientIds)
                ->get(['subject', 'oauth_client_id'])
                ->map(static fn (object $grant): string => $grant->subject.'|'.$grant->oauth_client_id)
                ->flip();

            $applications = array_fill_keys($clientIds, 0);
            foreach ($eligible as $user) {
                foreach ($clientIds as $clientId) {
                    if (! $held->has($user->getKey().'|'.$clientId)) {
                        $applications[$clientId]++;
                    }
                }
                if ($apply) {
                    $this->join($locked, $user, self::JOINED_BY_BACKFILL);
                }
            }

            return ['people' => $eligible->count(), 'applications' => $applications];
        }, 3);
    }

    /** Add one person to a default group they have not been taken out of, grant its applications and audit it. */
    private function join(AccessGroup $group, User $person, string $via): bool
    {
        // Locking reads throughout: the creating transaction may have taken its repeatable-read
        // snapshot (for example its email check) before this group's lock, and must still see
        // the group's applications and opt-outs as they are now.
        $optedOut = DB::table('access_group_opt_outs')
            ->where('access_group_id', $group->getKey())
            ->where('subject', $person->getKey())
            ->sharedLock()
            ->exists();
        if ($optedOut) {
            return false;
        }
        $added = DB::table('access_group_members')->insertOrIgnore([
            'access_group_id' => $group->getKey(),
            'subject' => $person->getKey(),
            'created_at' => now(),
            'updated_at' => now(),
        ]) === 1;
        if (! $added) {
            return false;
        }

        $granted = [];
        foreach ($this->reachableClientIds($group, current: true) as $clientId) {
            if ($this->grants->reconcile((string) $person->getKey(), $clientId) === 'granted') {
                $granted[] = $clientId;
            }
        }
        array_push($granted, ...$this->reconcileGoverned($group, (string) $person->getKey())['granted']);
        AuthAuditLog::create([
            'user_id' => $person->getKey(),
            'email' => $person->email,
            'event' => self::EVENT_MEMBER_ADDED,
            'auth_method' => 'default_access',
            'succeeded' => true,
            'metadata' => [
                'access_group_id' => $group->getKey(),
                'access_group_name' => $group->name,
                'granted_oauth_client_ids' => $granted,
                'joined_by' => $via,
            ],
        ]);

        return true;
    }

    public function addClient(Request $request, User $actor, AccessGroup $group, PassportClient $client): AccessGroup
    {
        return DB::transaction(function () use ($request, $actor, $group, $client): AccessGroup {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request);
            $locked = $this->lockGroup($group);
            $active = PassportClient::query()->whereKey($client->getKey())->lockForUpdate()->first();
            if (! $active instanceof PassportClient || $active->revoked) {
                throw ValidationException::withMessages(['client' => 'The selected application is not active.']);
            }
            $clientId = (string) $active->getKey();
            $application = $this->lists->governing($clientId);
            if ($application !== null) {
                return $this->setGroupEntry($request, $actor, $users, $locked, $application, ApplicationAccessEntry::EFFECT_ALLOW, $clientId);
            }
            $added = DB::table('access_group_clients')->insertOrIgnore([
                'access_group_id' => $locked->getKey(),
                'oauth_client_id' => $clientId,
                'created_at' => now(),
                'updated_at' => now(),
            ]) === 1;
            if (! $added) {
                return $locked;
            }

            $granted = [];
            foreach ($this->effectiveMemberSubjects($locked, activeOnly: true) as $subject) {
                if ($this->grants->reconcile($subject, $clientId) === 'granted') {
                    $granted[] = $subject;
                    $this->recordPerson($request, $actor, $users, $subject, DirectoryAdminService::EVENT_CLIENT_GRANTED, $locked, ['oauth_client_id' => $clientId]);
                }
            }
            $this->recordGroup($request, $actor, self::EVENT_CLIENT_ADDED, $locked, [
                'oauth_client_id' => $clientId,
                'granted_subjects' => $granted,
            ]);

            return $locked;
        }, 3);
    }

    public function removeClient(Request $request, User $actor, AccessGroup $group, PassportClient $client): AccessGroup
    {
        return DB::transaction(function () use ($request, $actor, $group, $client): AccessGroup {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request);
            $locked = $this->lockGroup($group);
            $clientId = (string) $client->getKey();
            $application = $this->lists->governing($clientId);
            if ($application !== null) {
                return $this->setGroupEntry($request, $actor, $users, $locked, $application, null, $clientId);
            }
            $removed = DB::table('access_group_clients')
                ->where('access_group_id', $locked->getKey())
                ->where('oauth_client_id', $clientId)
                ->delete() === 1;
            if (! $removed) {
                return $locked;
            }

            $revoked = [];
            foreach ($this->effectiveMemberSubjects($locked) as $subject) {
                if ($this->grants->reconcile($subject, $clientId) === 'revoked') {
                    $revoked[] = $subject;
                    $this->recordPerson($request, $actor, $users, $subject, DirectoryAdminService::EVENT_CLIENT_REVOKED, $locked, ['oauth_client_id' => $clientId]);
                }
            }
            $this->recordGroup($request, $actor, self::EVENT_CLIENT_REMOVED, $locked, [
                'oauth_client_id' => $clientId,
                'revoked_subjects' => $revoked,
            ]);

            return $locked;
        }, 3);
    }

    /**
     * Put one group inside another: everyone in $member, directly or through its own nested
     * groups, becomes a member of $group and gains what it and the groups containing it give.
     * Refused when $group is $member or is already inside it, which would close a cycle.
     */
    public function addMemberGroup(Request $request, User $actor, AccessGroup $group, AccessGroup $member): AccessGroup
    {
        return DB::transaction(function () use ($request, $actor, $group, $member): AccessGroup {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request);
            [$locked, $inner] = $this->lockPair($group, $member);
            if ((int) $locked->getKey() === (int) $inner->getKey()) {
                throw ValidationException::withMessages(['group' => 'A group cannot contain itself.']);
            }
            if ($this->hierarchy->wouldCycle((int) $locked->getKey(), (int) $inner->getKey())) {
                throw ValidationException::withMessages(['group' => "{$inner->name} already contains {$locked->name}, so it cannot also be inside it."]);
            }
            $added = DB::table('access_group_nestings')->insertOrIgnore([
                'access_group_id' => $locked->getKey(),
                'member_group_id' => $inner->getKey(),
                'created_at' => now(),
                'updated_at' => now(),
            ]) === 1;
            if (! $added) {
                return $locked;
            }

            $granted = $this->reconcileNesting($request, $actor, $users, $locked, $inner, 'granted');
            $this->recordGroup($request, $actor, self::EVENT_GROUP_NESTED, $locked, [
                'member_group_id' => $inner->getKey(),
                'member_group_name' => $inner->name,
                'granted_subjects' => $granted,
            ]);

            return $locked;
        }, 3);
    }

    /** Take a nested group out: its members keep only what something else still gives them. */
    public function removeMemberGroup(Request $request, User $actor, AccessGroup $group, AccessGroup $member): AccessGroup
    {
        return DB::transaction(function () use ($request, $actor, $group, $member): AccessGroup {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request);
            [$locked, $inner] = $this->lockPair($group, $member);
            // What the nesting reached, read before the edge goes.
            $clientIds = $this->reachableClientIds($locked);
            $governed = $this->lists->governedByGroup((int) $locked->getKey());
            $removed = DB::table('access_group_nestings')
                ->where('access_group_id', $locked->getKey())
                ->where('member_group_id', $inner->getKey())
                ->delete() === 1;
            if (! $removed) {
                return $locked;
            }

            $revoked = $this->reconcileNesting($request, $actor, $users, $locked, $inner, 'revoked', $clientIds, $governed);
            $this->recordGroup($request, $actor, self::EVENT_GROUP_UNNESTED, $locked, [
                'member_group_id' => $inner->getKey(),
                'member_group_name' => $inner->name,
                'revoked_subjects' => $revoked,
            ]);

            return $locked;
        }, 3);
    }

    /**
     * Recompute everyone in $inner against what $group reaches, and audit each person whose
     * access changed in the direction $kind names.
     *
     * @param  Collection<int, User>  $users
     * @param  'granted'|'revoked'  $kind
     * @param  list<string>|null  $clientIds
     * @param  Collection<int, RegisteredApplication>|null  $governed
     * @return list<string>
     */
    private function reconcileNesting(Request $request, User $actor, Collection $users, AccessGroup $group, AccessGroup $inner, string $kind, ?array $clientIds = null, ?Collection $governed = null): array
    {
        $clientIds ??= $this->reachableClientIds($group);
        $governed ??= $this->lists->governedByGroup((int) $group->getKey());
        $changed = [];
        foreach ($this->effectiveMemberSubjects($inner, activeOnly: $kind === 'granted') as $subject) {
            $clients = [];
            foreach ($clientIds as $clientId) {
                if ($this->grants->reconcile($subject, $clientId) === $kind) {
                    $clients[] = $clientId;
                }
            }
            foreach ($governed as $application) {
                array_push($clients, ...$this->lists->reconcilePerson($subject, $application)[$kind]);
            }
            if ($clients !== []) {
                $changed[] = $subject;
                $this->recordPerson($request, $actor, $users, $subject,
                    $kind === 'granted' ? DirectoryAdminService::EVENT_CLIENT_GRANTED : DirectoryAdminService::EVENT_CLIENT_REVOKED,
                    $group, ['oauth_client_ids' => $clients, 'member_group_id' => $inner->getKey()]);
            }
        }

        return $changed;
    }

    /**
     * Both groups locked in id order, so two nesting changes on the same pair never deadlock.
     *
     * @return array{0: AccessGroup, 1: AccessGroup}
     */
    private function lockPair(AccessGroup $group, AccessGroup $member): array
    {
        $locked = AccessGroup::query()->whereKey([$group->getKey(), $member->getKey()])->orderBy('id')->lockForUpdate()->get()->keyBy('id');
        $outer = $locked->get($group->getKey());
        $inner = $locked->get($member->getKey());
        abort_unless($outer instanceof AccessGroup && $inner instanceof AccessGroup, 404);

        return [$outer, $inner];
    }

    /**
     * Set or remove the group's entry on an application's access list, for an application
     * linked or unlinked through the group. Members are recomputed against the whole list, so
     * a member another entry denies gains nothing.
     *
     * @param  Collection<int, User>  $users
     */
    private function setGroupEntry(Request $request, User $actor, Collection $users, AccessGroup $group, RegisteredApplication $application, ?string $effect, string $clientId): AccessGroup
    {
        $key = ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_GROUP, (int) $group->getKey());
        if ($effect === null) {
            if ($this->lists->remove($application, $key) === null) {
                return $group;
            }
        } elseif (! $this->lists->put($application, ApplicationAccessEntry::PRINCIPAL_GROUP, $effect, ApplicationAccessEntry::SOURCE_ADMINISTRATOR,
            groupId: (int) $group->getKey(), createdBy: (int) $actor->getKey())['changed']) {
            return $group;
        }

        $changed = [];
        foreach ($this->effectiveMemberSubjects($group, activeOnly: true) as $subject) {
            $result = $this->lists->reconcilePerson($subject, $application);
            $clientIds = $effect === null ? $result['revoked'] : $result['granted'];
            if ($clientIds !== []) {
                $changed[] = $subject;
                $this->recordPerson($request, $actor, $users, $subject,
                    $effect === null ? DirectoryAdminService::EVENT_CLIENT_REVOKED : DirectoryAdminService::EVENT_CLIENT_GRANTED,
                    $group, ['oauth_client_ids' => $clientIds, 'registered_application_key' => $application->key]);
            }
        }
        $this->recordGroup($request, $actor, $effect === null ? self::EVENT_CLIENT_REMOVED : self::EVENT_CLIENT_ADDED, $group, [
            'oauth_client_id' => $clientId,
            'registered_application_key' => $application->key,
            'access_list_entry' => $key,
            $effect === null ? 'revoked_subjects' : 'granted_subjects' => $changed,
        ]);

        return $group;
    }

    /**
     * Recompute one member against every active list that names the group.
     *
     * @return array{granted: list<string>, revoked: list<string>}
     */
    private function reconcileGoverned(AccessGroup $group, string $subject): array
    {
        $changes = ['granted' => [], 'revoked' => []];
        foreach ($this->lists->governedByGroup((int) $group->getKey()) as $application) {
            $result = $this->lists->reconcilePerson($subject, $application);
            array_push($changes['granted'], ...$result['granted']);
            array_push($changes['revoked'], ...$result['revoked']);
        }

        return $changes;
    }

    /** @return list<string> */
    public function memberSubjects(AccessGroup $group, bool $activeOnly = false): array
    {
        $query = DB::table('access_group_members')
            ->where('access_group_id', $group->getKey())
            ->orderBy('subject');
        if ($activeOnly) {
            // A deleted person keeps their memberships until purged, but is never granted again.
            $query->whereIn('subject', User::query()->select('id'));
        }

        return $query->pluck('subject')->map(static fn (mixed $subject): string => (string) $subject)->all();
    }

    /**
     * The group's applications. $current makes it a locking read, which sees the latest commit
     * rather than a repeatable-read snapshot the transaction may have taken before its locks.
     *
     * @return list<string>
     */
    public function clientIds(AccessGroup $group, bool $current = false): array
    {
        return DB::table('access_group_clients')
            ->where('access_group_id', $group->getKey())
            ->orderBy('oauth_client_id')
            ->when($current, static fn ($query) => $query->sharedLock())
            ->pluck('oauth_client_id')
            ->map(static fn (mixed $id): string => (string) $id)
            ->all();
    }

    /**
     * Everyone in the group, directly or through a group nested in it.
     *
     * @return list<string>
     */
    public function effectiveMemberSubjects(AccessGroup $group, bool $activeOnly = false): array
    {
        return $this->hierarchy->membersOf([(int) $group->getKey()], $activeOnly);
    }

    /**
     * The applications a member of this group reaches through it: its own and those of every
     * group containing it.
     *
     * @return list<string>
     */
    public function reachableClientIds(AccessGroup $group, bool $current = false): array
    {
        return DB::table('access_group_clients')
            ->whereIn('access_group_id', $this->hierarchy->withContaining([(int) $group->getKey()]))
            ->orderBy('oauth_client_id')
            ->when($current, static fn ($query) => $query->sharedLock())
            ->distinct()
            ->pluck('oauth_client_id')
            ->map(static fn (mixed $id): string => (string) $id)
            ->all();
    }

    private function lockGroup(AccessGroup $group): AccessGroup
    {
        $locked = AccessGroup::query()->whereKey($group->getKey())->lockForUpdate()->first();
        abort_unless($locked instanceof AccessGroup, 404);

        return $locked;
    }

    private function assertNameAvailable(string $name, ?AccessGroup $except = null): void
    {
        $taken = AccessGroup::query()
            ->where('name', $name)
            ->when($except !== null, static fn ($query) => $query->whereKeyNot($except->getKey()))
            ->exists();
        if ($taken) {
            throw ValidationException::withMessages(['name' => 'Another group already has this name.']);
        }
    }

    /**
     * @param  Collection<int, User>  $users
     * @param  array<string, mixed>  $metadata
     */
    private function recordPerson(Request $request, User $actor, Collection $users, string $subject, string $event, AccessGroup $group, array $metadata): void
    {
        $person = $users->first(static fn (User $user): bool => (string) $user->getKey() === $subject);
        if (! $person instanceof User) {
            return;
        }
        $this->audit->record($request, $actor, $person, $event, [
            ...$metadata,
            'access_group_id' => $group->getKey(),
            'access_group_name' => $group->name,
        ]);
    }

    /** @param array<string, mixed> $metadata */
    private function recordGroup(Request $request, User $actor, string $event, AccessGroup $group, array $metadata = []): void
    {
        AuthAuditLog::create([
            'user_id' => null,
            'acting_user_id' => $actor->getKey(),
            'email' => null,
            'event' => $event,
            'auth_method' => 'admin',
            'succeeded' => true,
            'ip_address' => ClientIp::resolve($request),
            'user_agent' => $request->userAgent(),
            'session_id' => $request->hasSession() ? $request->session()->getId() : null,
            'metadata' => [
                'access_group_id' => $group->getKey(),
                'access_group_name' => $group->name,
                ...$metadata,
            ],
        ]);
    }
}
