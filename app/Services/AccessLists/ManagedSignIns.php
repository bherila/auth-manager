<?php

namespace BWH\AuthManager\Services\AccessLists;

use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\ApplicationAccessEntry as Entry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessGroupHierarchy;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;

/** The narrow subset of a sign-in list a delegated manager can change. */
final class ManagedSignIns
{
    public function __construct(private ApplicationAccessLists $lists, private AccessGroupHierarchy $hierarchy) {}

    /** @return Collection<int,RegisteredApplication> */
    public function applications(User $actor): Collection
    {
        $ids = Entry::query()->where('verb', Entry::VERB_MANAGE_SIGN_IN)
            ->where('effect', Entry::EFFECT_ALLOW)->distinct()->pluck('registered_application_id');
        if ($ids->isEmpty()) {
            return collect();
        }

        return RegisteredApplication::query()->whereKey($ids->all())->where('enabled', true)->orderBy('name')->get()
            ->filter(fn (RegisteredApplication $app): bool => $this->allows($actor, $app));
    }

    private function allows(User $actor, RegisteredApplication $app): bool
    {
        return $actor->canLogin() && ! $actor->isTestLogin() && $app->enabled
            && $this->lists->allows($actor, $app, Entry::VERB_MANAGE_SIGN_IN)
            && $this->lists->allows($actor, $app);
    }

    public function application(User $actor, string $key): RegisteredApplication
    {
        $app = RegisteredApplication::query()->where('key', $key)->sharedLock()->firstOrFail();
        abort_unless($app->key === $key && $this->allows($actor, $app), 404);

        return $app;
    }

    /**
     * Protect even dormant delegates. An ordinary sign-in change must never activate
     * or take away someone's administrative authority.
     *
     * @param  Collection<int,User>  $users
     * @return array{people:Collection<int,User>,groups:Collection<int,AccessGroup>}
     */
    private function eligible(RegisteredApplication $app, User $actor, Collection $users): array
    {
        $roles = Entry::query()->where('registered_application_id', $app->id)
            ->whereIn('verb', Entry::ADMINISTRATION_VERBS)->where('effect', Entry::EFFECT_ALLOW)->sharedLock()->get();
        $delegates = $this->subjects($roles);
        $people = $users->filter(fn (User $user): bool => ! $user->is($actor) && ! isset($delegates[$user->id])
            && ! $user->isTestLogin() && $user->canLogin() && $user->roleNames() === ['user'])->keyBy('id');

        $offered = Entry::query()->where('registered_application_id', $app->id)
            ->where('verb', Entry::VERB_OFFER_GROUP)->where('effect', Entry::EFFECT_ALLOW)->sharedLock()->pluck('access_group_id');
        // Exclude every parent of a protected person's group, without exposing a roster.
        $unsafe = $offered->isEmpty() ? [] : $this->hierarchy->withContaining(
            DB::table('access_group_members')->whereIntegerNotInRaw('subject', $people->keys()->all())
                ->distinct()->sharedLock()->pluck('access_group_id')->map(fn ($id): int => (int) $id)->all()
        );
        $groups = AccessGroup::query()->whereKey($offered->diff($unsafe)->all())->orderBy('name')->sharedLock()->get()->keyBy('id');

        return compact('people', 'groups');
    }

    /** @param Collection<int,Entry> $entries
     * @return array<int,true>
     */
    private function subjects(Collection $entries): array
    {
        $groups = $entries->where('principal', Entry::PRINCIPAL_GROUP)->pluck('access_group_id')->all();
        $ids = $entries->where('principal', Entry::PRINCIPAL_PERSON)->pluck('subject')->all();

        return array_fill_keys(array_map('intval', [...$ids, ...$this->hierarchy->membersOf($groups)]), true);
    }

    /** @return array<string,mixed> */
    public function page(User $actor, RegisteredApplication $app): array
    {
        $users = User::query()->get(['id', 'user_role', 'disabled_at', 'merged_into_id', 'is_test_login']);
        ['people' => $people,'groups' => $groups] = $this->eligible($app, $actor, $users);
        $entries = Entry::query()->where('registered_application_id', $app->id)->where('verb', Entry::VERB_ACCESS);
        $existing = (clone $entries)->where('principal', Entry::PRINCIPAL_GROUP)->pluck('access_group_id');
        $direct = $entries->where('effect', Entry::EFFECT_ALLOW)->where('principal', Entry::PRINCIPAL_PERSON)
            ->whereIntegerInRaw('subject', $people->keys()->all())->orderBy('id')->simplePaginate(25);

        return [
            'direct' => $direct,
            'emails' => User::query()->whereKey($direct->pluck('subject')->all())->pluck('email', 'id'),
            'available' => $groups->except($existing->all()),
            'granted' => Entry::query()->where('registered_application_id', $app->id)->where('verb', Entry::VERB_ACCESS)
                ->where('principal', Entry::PRINCIPAL_GROUP)->where('effect', Entry::EFFECT_ALLOW)
                ->whereIn('access_group_id', $groups->keys())->orderBy('id')->get()->mapWithKeys(
                    fn (Entry $entry): array => [$entry->id => $groups->get($entry->access_group_id)->name]),
        ];
    }

    /**
     * Under the directory lock. Bind confirmation to the resolved identities and
     * effective outcomes, including members through nested groups, not just totals.
     *
     * @param  Collection<int,User>  $users
     * @param  array{email?:string,group_id?:int,entry_id?:int}  $input
     * @return array{entry:?Entry,group_id:?int,subject:?int,label:string,impact:string,revision:string}
     */
    public function plan(User $actor, RegisteredApplication $app, Collection $users, array $input): array
    {
        ['people' => $people,'groups' => $groups] = $this->eligible($app, $actor, $users);
        $entries = Entry::query()->where('registered_application_id', $app->id)
            ->where('verb', Entry::VERB_ACCESS)->orderBy('id')->lockForUpdate()->get();
        $entry = null;
        $groupId = $subject = null;
        if (isset($input['entry_id'])) {
            $entry = $entries->find($input['entry_id']);
            abort_unless($entry && $entry->effect === Entry::EFFECT_ALLOW && in_array($entry->principal, [Entry::PRINCIPAL_PERSON, Entry::PRINCIPAL_GROUP], true), 404);
            $groupId = $entry->access_group_id;
            $subject = $entry->subject;
        } elseif (isset($input['email'])) {
            $email = User::emailKey($input['email']);
            $matches = $users->filter(fn (User $u): bool => User::emailKey((string) $u->email) === $email);
            abort_unless($matches->count() === 1 && $matches->sole()->email_verified_at !== null, 404);
            $subject = (int) $matches->sole()->id;
        } else {
            $groupId = $input['group_id'] ?? null;
        }
        abort_unless(($subject === null) !== ($groupId === null), 404);
        $key = Entry::keyFor($subject === null ? Entry::PRINCIPAL_GROUP : Entry::PRINCIPAL_PERSON, $groupId, $subject);
        abort_unless($entries->firstWhere('principal_key', $key)?->id === $entry?->id, 404);
        $others = $entries->reject(fn (Entry $row): bool => $row->principal_key === $key);
        if ($subject !== null) {
            $user = $people->get($subject);
            abort_unless($user, 404);
            $label = (string) $user->email;
            $members = [$subject];
        } else {
            $group = $groups->get($groupId);
            abort_unless($group, 404);
            $label = $group->name;
            $members = array_map('intval', $this->hierarchy->membersOf([$groupId]));
            abort_if(array_diff($members, $people->keys()->all()) !== [], 404);
        }

        // All targets here are ordinary users. Broad allows cover all of them,
        // Administrators covers none, and explicit blocks always win.
        $allows = $others->where('effect', Entry::EFFECT_ALLOW);
        $all = $allows->whereIn('principal', Entry::ALLOW_ONLY_PRINCIPALS)->isNotEmpty();
        $denied = array_keys($this->subjects($others->where('effect', Entry::EFFECT_DENY)));
        $eligible = array_diff($members, $denied);
        $remaining = $all ? $eligible : array_intersect($eligible, array_keys($this->subjects($allows)));
        $change = count($eligible) - count($remaining);
        if ($subject !== null) {
            abort_if($eligible === [] && ! $entry, 404);
            $through = $groups->only($this->hierarchy->groupsOf($subject))->only($allows->pluck('access_group_id')->filter()->all())->first();
            $impact = match (true) {
                ! $entry => __('This person will have a direct sign-in grant.'),
                $eligible === [] => __('A block still prevents sign-in.'),
                $remaining === [] => __('This person will lose sign-in access.'),
                $through !== null => __('Still has access through :group.', ['group' => $through->name]),
                default => __('Still has access through another rule.'),
            };
        } else {
            $counts = ['members' => count($members), 'change' => $change, 'keep' => count($remaining)];
            $impact = $entry
                ? __('Members including nested groups: :members. Losing access: :change. Keeping access: :keep.', $counts)
                : __('Members including nested groups: :members. Gaining access: :change. Already allowed: :keep.', $counts);
        }
        $revision = hash('sha256', json_encode([
            $actor->id, $actor->credential_version, $app->id, $app->key, $app->name, $this->lists->clientIds($app),
            $key, $entry?->id, $label, $members, $eligible, $remaining, $impact,
        ], JSON_THROW_ON_ERROR));

        return ['entry' => $entry, 'group_id' => $groupId, 'subject' => $subject, 'label' => $label, 'impact' => $impact, 'revision' => $revision];
    }
}
