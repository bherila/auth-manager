<?php

namespace BWH\AuthManager\Services;

use BWH\AuthManager\Models\User;
use Illuminate\Support\Facades\DB;

/**
 * Groups inside groups (docs/access-groups.md). A group's members are its own members and, through
 * every group it contains, theirs, at any depth; a person is in every group that contains one of
 * their groups. The nesting never has a cycle: {@see AccessGroupService} refuses an edge that would
 * close one, under the directory lock every group change takes, and a directory import refuses an
 * archive that holds one. The closures below still stop at a group they have already seen.
 *
 * Every read is a locking read, so a caller holding locks sees the latest committed nesting rather
 * than a repeatable-read snapshot taken before them.
 */
final class AccessGroupHierarchy
{
    /**
     * The groups and every group nested in them, at any depth.
     *
     * @param  list<int>  $groupIds
     * @return list<int>
     */
    public function withNested(array $groupIds): array
    {
        return $groupIds === [] ? [] : self::closure($this->edges(downward: true), $groupIds);
    }

    /**
     * The groups and every group that contains one of them, at any depth.
     *
     * @param  list<int>  $groupIds
     * @return list<int>
     */
    public function withContaining(array $groupIds): array
    {
        return $groupIds === [] ? [] : self::closure($this->edges(downward: false), $groupIds);
    }

    /** Whether nesting $member inside $group would make a group contain itself. */
    public function wouldCycle(int $group, int $member): bool
    {
        return in_array($group, $this->withNested([$member]), true);
    }

    /**
     * Every group this person is in: those they joined and every group containing one of those.
     *
     * @return list<int>
     */
    public function groupsOf(int|string $subject): array
    {
        return $this->withContaining($this->directGroupsOf($subject));
    }

    /** @return list<int> */
    public function directGroupsOf(int|string $subject): array
    {
        return DB::table('access_group_members')
            ->where('subject', $subject)
            ->sharedLock()
            ->orderBy('access_group_id')
            ->pluck('access_group_id')
            ->map(static fn (mixed $id): int => (int) $id)
            ->all();
    }

    /**
     * Everyone in these groups, directly or through a nested group, by subject.
     *
     * @param  list<int>  $groupIds
     * @return list<string>
     */
    public function membersOf(array $groupIds, bool $activeOnly = false): array
    {
        $groups = $this->withNested($groupIds);
        if ($groups === []) {
            return [];
        }
        $query = DB::table('access_group_members')
            ->whereIn('access_group_id', $groups)
            ->sharedLock()
            ->distinct()
            ->orderBy('subject');
        if ($activeOnly) {
            // A deleted person keeps their memberships until purged, but is never granted again.
            $query->whereIn('subject', User::query()->select('id'));
        }

        return $query->pluck('subject')->map(static fn (mixed $subject): string => (string) $subject)->all();
    }

    /**
     * The groups nested directly in this one.
     *
     * @return list<int>
     */
    public function memberGroupsOf(int $groupId): array
    {
        return $this->edges(downward: true)[$groupId] ?? [];
    }

    /**
     * Member-to-container edges, for callers resolving many people's groups with one read and
     * {@see closure()}.
     *
     * @return array<int, list<int>>
     */
    public function containingEdges(): array
    {
        return $this->edges(downward: false);
    }

    /**
     * The start groups and everything reachable from them along the edges, sorted.
     *
     * @param  array<int, list<int>>  $edges
     * @param  list<int>  $start
     * @return list<int>
     */
    public static function closure(array $edges, array $start): array
    {
        $seen = [];
        $queue = $start;
        while ($queue !== []) {
            $group = array_pop($queue);
            if (isset($seen[$group])) {
                continue;
            }
            $seen[$group] = true;
            foreach ($edges[$group] ?? [] as $next) {
                if (! isset($seen[$next])) {
                    $queue[] = $next;
                }
            }
        }
        $groups = array_keys($seen);
        sort($groups);

        return $groups;
    }

    /**
     * Whether these container-to-member edges hold a cycle, a group containing itself included.
     *
     * @param  list<array{0: int, 1: int}>  $pairs
     */
    public static function hasCycle(array $pairs): bool
    {
        $edges = [];
        foreach ($pairs as [$group, $member]) {
            if ($group === $member) {
                return true;
            }
            $edges[$group][] = $member;
        }
        foreach (array_keys($edges) as $group) {
            foreach ($edges[$group] as $member) {
                if (in_array($group, self::closure($edges, [$member]), true)) {
                    return true;
                }
            }
        }

        return false;
    }

    /** @return array<int, list<int>> container => members when downward, member => containers otherwise */
    private function edges(bool $downward): array
    {
        $edges = [];
        foreach (DB::table('access_group_nestings')->sharedLock()->orderBy('id')->get(['access_group_id', 'member_group_id']) as $row) {
            $from = (int) ($downward ? $row->access_group_id : $row->member_group_id);
            $edges[$from][] = (int) ($downward ? $row->member_group_id : $row->access_group_id);
        }

        return $edges;
    }
}
