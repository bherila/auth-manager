<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessGroupHierarchy;
use BWH\AuthManager\Services\AccessGroupService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

/** Provider-administrator management of access groups; see docs/access-groups.md. */
class AccessGroupAdminController extends Controller
{
    public function __construct(private readonly AccessGroupService $groups, private readonly AccessGroupHierarchy $hierarchy) {}

    public function index(): JsonResponse
    {
        return response()->json([
            'groups' => AccessGroup::query()->orderBy('name')->orderBy('id')->get()
                ->map(fn (AccessGroup $group): array => $this->payload($group))
                ->values(),
        ]);
    }

    public function store(Request $request): JsonResponse
    {
        $input = $this->validated($request);
        $group = $this->groups->create($request, $this->actor($request), $input['name'], $input['description']);

        return response()->json(['group' => $this->payload($group)], 201);
    }

    public function update(Request $request, AccessGroup $group): JsonResponse
    {
        $input = $this->validated($request);
        $updated = $this->groups->update($request, $this->actor($request), $group, $input['name'], $input['description']);

        return response()->json(['group' => $this->payload($updated)]);
    }

    public function destroy(Request $request, AccessGroup $group): Response
    {
        $this->groups->delete($request, $this->actor($request), $group);

        return response()->noContent();
    }

    public function addMember(Request $request, AccessGroup $group, User $user): JsonResponse
    {
        return response()->json(['group' => $this->payload($this->groups->addMember($request, $this->actor($request), $group, $user))]);
    }

    public function removeMember(Request $request, AccessGroup $group, User $user): JsonResponse
    {
        return response()->json(['group' => $this->payload($this->groups->removeMember($request, $this->actor($request), $group, $user))]);
    }

    /** Put another group inside this one; refused when that would make a group contain itself. */
    public function addMemberGroup(Request $request, AccessGroup $group, AccessGroup $member): JsonResponse
    {
        return response()->json(['group' => $this->payload($this->groups->addMemberGroup($request, $this->actor($request), $group, $member))]);
    }

    public function removeMemberGroup(Request $request, AccessGroup $group, AccessGroup $member): JsonResponse
    {
        return response()->json(['group' => $this->payload($this->groups->removeMemberGroup($request, $this->actor($request), $group, $member))]);
    }

    /** New accounts join a default group automatically; existing people are added by backfill. */
    public function setAutoJoin(Request $request, AccessGroup $group): JsonResponse
    {
        $input = $request->validate(['auto_join' => ['required', 'boolean']]);

        return response()->json(['group' => $this->payload($this->groups->setAutoJoin($request, $this->actor($request), $group, (bool) $input['auto_join']))]);
    }

    /** @return array{name:string, description:?string} */
    private function validated(Request $request): array
    {
        $input = $request->validate([
            'name' => ['required', 'string', 'max:'.AccessGroup::NAME_MAX_LENGTH],
            'description' => ['present', 'nullable', 'string', 'max:'.AccessGroup::DESCRIPTION_MAX_LENGTH],
        ]);
        $description = $input['description'] === null ? null : trim((string) $input['description']);

        return [
            'name' => trim((string) $input['name']),
            'description' => $description === '' ? null : $description,
        ];
    }

    private function actor(Request $request): User
    {
        /** @var User $actor */
        $actor = $request->user();

        return $actor;
    }

    /**
     * member_ids and member_count are the people in the group itself; member_group_ids the groups
     * nested directly in it; effective_member_count everyone it reaches through them as well.
     *
     * @return array{id:int, name:string, description:?string, auto_join:bool, member_ids:list<int>, member_count:int, member_group_ids:list<int>, effective_member_count:int, client_ids:list<string>}
     */
    private function payload(AccessGroup $group): array
    {
        $members = array_map(static fn (string $subject): int => (int) $subject, $this->groups->memberSubjects($group, activeOnly: true));

        return [
            'id' => (int) $group->getKey(),
            'name' => $group->name,
            'description' => $group->description,
            'auto_join' => (bool) $group->auto_join,
            'member_ids' => $members,
            'member_count' => count($members),
            'member_group_ids' => $this->hierarchy->memberGroupsOf((int) $group->getKey()),
            'effective_member_count' => count($this->groups->effectiveMemberSubjects($group, activeOnly: true)),
            'applications' => $this->reaches($group),
        ];
    }

    /**
     * The applications whose access lists name this group or a group containing it, read only:
     * access is changed on each application's list.
     *
     * @return list<array{key: string, name: string, effect: string, via_group_id: ?int, via_group_name: ?string}>
     */
    private function reaches(AccessGroup $group): array
    {
        $id = (int) $group->getKey();
        $entries = ApplicationAccessEntry::query()
            ->whereIn('access_group_id', $this->hierarchy->withContaining([$id]))
            ->where('verb', ApplicationAccessEntry::VERB_ACCESS)
            ->get(['registered_application_id', 'access_group_id', 'effect']);
        if ($entries->isEmpty()) {
            return [];
        }
        $applications = RegisteredApplication::query()->whereKey($entries->pluck('registered_application_id')->unique()->all())->get()->keyBy('id');
        $groupNames = AccessGroup::query()->whereKey($entries->pluck('access_group_id')->unique()->all())->pluck('name', 'id');

        // One row per application: a deny anywhere on the path decides, then the group's own entry.
        return $entries->groupBy('registered_application_id')
            ->map(function ($rows, $applicationId) use ($applications, $groupNames, $id): ?array {
                $application = $applications->get($applicationId);
                if (! $application instanceof RegisteredApplication) {
                    return null;
                }
                $deciding = $rows->sortBy(static fn (ApplicationAccessEntry $entry): string => ($entry->effect === ApplicationAccessEntry::EFFECT_DENY ? '0' : '1')
                    .((int) $entry->access_group_id === $id ? '0' : '1'))->first();
                $via = (int) $deciding->access_group_id === $id ? null : (int) $deciding->access_group_id;

                return [
                    'key' => $application->key,
                    'name' => $application->name,
                    'effect' => $deciding->effect,
                    'via_group_id' => $via,
                    'via_group_name' => $via === null ? null : ($groupNames[$via] ?? null),
                ];
            })
            ->filter()
            ->sortBy('name', SORT_NATURAL | SORT_FLAG_CASE)
            ->values()
            ->all();
    }
}
