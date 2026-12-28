<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

/**
 * Groups name sets of people for application access lists (docs/application-access-lists.md),
 * and nothing else: no roles, no application permissions. A group reaches an application only
 * through an entry for it on that application's list, so every membership change recomputes
 * the applications whose lists name the group, and the per-person `oauth_client_grants` rows
 * that sign-in checks follow, exactly as they would for a person's own entry.
 *
 * Every change holds the directory lock that list changes take, so the two never interleave.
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

    public const EVENT_AUTO_JOIN_CHANGED = 'access_group_auto_join_changed';

    public const EVENT_GROUP_NESTED = 'access_group_nested';

    public const EVENT_GROUP_UNNESTED = 'access_group_unnested';

    /** How a person came to join a default group, recorded on the membership audit row. */
    public const JOINED_BY_DIRECTORY_ADMIN = 'directory_admin';

    public const JOINED_BY_INVITATION = 'invitation';

    public const JOINED_BY_APPLICATION_REGISTRATION = 'application_registration';

    public const JOINED_BY_BACKFILL = 'backfill';

    /** Chosen for them on their invitation, not a default group. */
    public const JOINED_BY_INVITATION_CHOICE = 'invitation_choice';

    /** What became of joining a group without an administrator adding the person there and then. */
    public const JOINED = 'joined';

    public const ALREADY_MEMBER = 'already_member';

    public const OPTED_OUT = 'opted_out';

    public function __construct(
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
            $governed = $this->lists->governedByGroup((int) $locked->getKey());
            // Explicit, not left to the foreign-key cascade, so reconciliation below never
            // sees the group's rows on a connection that does not enforce foreign keys.
            DB::table('access_group_nestings')->where('access_group_id', $locked->getKey())->orWhere('member_group_id', $locked->getKey())->delete();
            DB::table('access_group_members')->where('access_group_id', $locked->getKey())->delete();
            ApplicationAccessEntry::query()->where('access_group_id', $locked->getKey())->delete();
            $locked->delete();

            $revoked = [];
            foreach ($subjects as $subject) {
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
                'registered_application_keys' => $governed->pluck('key')->all(),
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
                throw ValidationException::withMessages(['user' => __('Test logins are granted applications individually and cannot join a group.')]);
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

            $changes = $this->reconcileGoverned($locked, (string) $person->getKey());
            $this->audit->record($request, $actor, $person, self::EVENT_MEMBER_ADDED, [
                'access_group_id' => $locked->getKey(),
                'access_group_name' => $locked->name,
                // A Deny for the group takes access away, so a new member can lose some too.
                'granted_oauth_client_ids' => $changes['granted'],
                'revoked_oauth_client_ids' => $changes['revoked'],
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

            $changes = $this->reconcileGoverned($locked, (string) $person->getKey());
            $this->audit->record($request, $actor, $person, self::EVENT_MEMBER_REMOVED, [
                'access_group_id' => $locked->getKey(),
                'access_group_name' => $locked->name,
                // Leaving a group with a Deny gives back what the Deny was holding off.
                'granted_oauth_client_ids' => $changes['granted'],
                'revoked_oauth_client_ids' => $changes['revoked'],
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
                if ($this->join($group, $person, $via) === self::JOINED) {
                    $joined[] = (int) $group->getKey();
                }
            }
            // A new account is one of Authenticated Users: every list that allows Authenticated Users now allows it.
            foreach ($this->lists->governed() as $application) {
                $this->lists->reconcilePerson((string) $person->getKey(), $application);
            }

            return $joined;
        });
    }

    /**
     * Bring every existing account into a default group, except deleted accounts, test logins,
     * current members and anyone an administrator took out of it. Without $apply nothing is
     * written: the result says how many people would join and, by application key, how many
     * of them would gain each application whose list allows the group.
     *
     * @return array{people:int, applications:array<string,int>}
     */
    public function backfill(AccessGroup $group, bool $apply): array
    {
        return DB::transaction(function () use ($group, $apply): array {
            $users = $this->administrators->lockDirectory();
            $locked = $this->lockGroup($group);
            if (! $locked->auto_join) {
                throw ValidationException::withMessages(['group' => __('Only a group that new accounts join automatically can be backfilled.')]);
            }
            $excluded = DB::table('access_group_members')->where('access_group_id', $locked->getKey())->pluck('subject')
                ->merge(DB::table('access_group_opt_outs')->where('access_group_id', $locked->getKey())->pluck('subject'))
                ->map(static fn (mixed $subject): int => (int) $subject)
                ->flip();
            $eligible = $users->filter(static fn (User $user): bool => ! $user->trashed() && ! $user->isTestLogin()
                && ! $excluded->has((int) $user->getKey()))->values();
            // Joining adds the group's entries to what each person matches: they gain an
            // application the group is allowed when nothing allows or denies them there today.
            $groupKeys = array_map(static fn (int $id): string => ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_GROUP, $id),
                $this->hierarchy->withContaining([(int) $locked->getKey()]));
            $opening = $this->lists->governedByGroup((int) $locked->getKey())->filter(function (RegisteredApplication $application) use ($groupKeys): bool {
                $effects = $this->lists->entries($application)->whereIn('principal_key', $groupKeys)->pluck('effect');

                return $effects->contains(ApplicationAccessEntry::EFFECT_ALLOW) && ! $effects->contains(ApplicationAccessEntry::EFFECT_DENY);
            });

            $applications = $opening->mapWithKeys(static fn (RegisteredApplication $application): array => [$application->key => 0])->all();
            foreach ($eligible as $user) {
                foreach ($opening as $application) {
                    if ($this->lists->matching($user, $application)->isEmpty()) {
                        $applications[$application->key]++;
                    }
                }
                if ($apply) {
                    $this->join($locked, $user, self::JOINED_BY_BACKFILL);
                }
            }

            return ['people' => $eligible->count(), 'applications' => $applications];
        }, 3);
    }

    /**
     * Put someone in a group an administrator chose on their invitation, as that administrator. Call
     * it inside the acceptance, holding the directory lock and the group's. An opt-out wins: the
     * invitation never looked at who the person was.
     *
     * @return self::JOINED|self::ALREADY_MEMBER|self::OPTED_OUT
     */
    public function joinInvited(AccessGroup $group, User $person, User $chooser, AccessInvitation $invitation): string
    {
        return $this->join($group, $person, self::JOINED_BY_INVITATION_CHOICE, [
            'acting_user_id' => $chooser->getKey(), 'auth_method' => 'invitation',
        ], ['invitation_id' => $invitation->getKey()]);
    }

    /**
     * Add one person to a group they have not been taken out of, grant its applications and audit it.
     *
     * @param  array<string, mixed>  $audit
     * @param  array<string, mixed>  $metadata
     * @return self::JOINED|self::ALREADY_MEMBER|self::OPTED_OUT
     */
    private function join(AccessGroup $group, User $person, string $via, array $audit = [], array $metadata = []): string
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
            return self::OPTED_OUT;
        }
        $added = DB::table('access_group_members')->insertOrIgnore([
            'access_group_id' => $group->getKey(),
            'subject' => $person->getKey(),
            'created_at' => now(),
            'updated_at' => now(),
        ]) === 1;
        if (! $added) {
            return self::ALREADY_MEMBER;
        }

        $changes = $this->reconcileGoverned($group, (string) $person->getKey());
        AuthAuditLog::create([
            'user_id' => $person->getKey(),
            'email' => $person->email,
            'event' => self::EVENT_MEMBER_ADDED,
            'auth_method' => 'default_access',
            'succeeded' => true,
            ...$audit,
            'metadata' => [
                ...$metadata,
                'access_group_id' => $group->getKey(),
                'access_group_name' => $group->name,
                'granted_oauth_client_ids' => $changes['granted'],
                'revoked_oauth_client_ids' => $changes['revoked'],
                'joined_by' => $via,
            ],
        ]);

        return self::JOINED;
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

            $changed = $this->reconcileNesting($request, $actor, $users, $locked, $inner);
            $this->recordGroup($request, $actor, self::EVENT_GROUP_NESTED, $locked, [
                'member_group_id' => $inner->getKey(),
                'member_group_name' => $inner->name,
                'granted_subjects' => $changed['granted'],
                'revoked_subjects' => $changed['revoked'],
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
            $governed = $this->lists->governedByGroup((int) $locked->getKey());
            $removed = DB::table('access_group_nestings')
                ->where('access_group_id', $locked->getKey())
                ->where('member_group_id', $inner->getKey())
                ->delete() === 1;
            if (! $removed) {
                return $locked;
            }

            $changed = $this->reconcileNesting($request, $actor, $users, $locked, $inner, $governed);
            $this->recordGroup($request, $actor, self::EVENT_GROUP_UNNESTED, $locked, [
                'member_group_id' => $inner->getKey(),
                'member_group_name' => $inner->name,
                'granted_subjects' => $changed['granted'],
                'revoked_subjects' => $changed['revoked'],
            ]);

            return $locked;
        }, 3);
    }

    /**
     * Recompute everyone in $inner against what $group reaches, and audit each person whose
     * access changed. Either direction can follow either edit: a Deny for $group takes access
     * away when the nesting is added and gives it back when the nesting is removed.
     *
     * @param  Collection<int, User>  $users
     * @param  Collection<int, RegisteredApplication>|null  $governed
     * @return array{granted: list<string>, revoked: list<string>} the people whose access changed
     */
    private function reconcileNesting(Request $request, User $actor, Collection $users, AccessGroup $group, AccessGroup $inner, ?Collection $governed = null): array
    {
        $governed ??= $this->lists->governedByGroup((int) $group->getKey());
        $changed = ['granted' => [], 'revoked' => []];
        // Deleted people too: reconcilePerson never grants them, but still takes away.
        foreach ($this->effectiveMemberSubjects($inner) as $subject) {
            $clients = ['granted' => [], 'revoked' => []];
            foreach ($governed as $application) {
                $result = $this->lists->reconcilePerson($subject, $application);
                array_push($clients['granted'], ...$result['granted']);
                array_push($clients['revoked'], ...$result['revoked']);
            }
            foreach (['granted' => DirectoryAdminService::EVENT_CLIENT_GRANTED, 'revoked' => DirectoryAdminService::EVENT_CLIENT_REVOKED] as $kind => $event) {
                if ($clients[$kind] !== []) {
                    $changed[$kind][] = $subject;
                    $this->recordPerson($request, $actor, $users, $subject, $event, $group,
                        ['oauth_client_ids' => $clients[$kind], 'member_group_id' => $inner->getKey()]);
                }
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
     * Recompute one member against every list that names the group or a group containing it.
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
     * Everyone in the group, directly or through a group nested in it.
     *
     * @return list<string>
     */
    public function effectiveMemberSubjects(AccessGroup $group, bool $activeOnly = false): array
    {
        return $this->hierarchy->membersOf([(int) $group->getKey()], $activeOnly);
    }

    private function lockGroup(AccessGroup $group): AccessGroup
    {
        $locked = AccessGroup::query()->whereKey($group->getKey())->lockForUpdate()->first();
        abort_unless($locked instanceof AccessGroup, 404);

        return $locked;
    }

    private function assertNameAvailable(string $name, ?AccessGroup $except = null): void
    {
        $reserved = AccessGroup::reservedName($name);
        if ($reserved !== null) {
            throw ValidationException::withMessages(['name' => "\"{$reserved}\" is a built-in name on access lists. Choose another name for the group."]);
        }
        $taken = AccessGroup::query()
            ->where('name', $name)
            ->when($except !== null, static fn ($query) => $query->whereKeyNot($except->getKey()))
            ->exists();
        if ($taken) {
            throw ValidationException::withMessages(['name' => __('Another group already has this name.')]);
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
