<?php

namespace Tests\Unit;

use BWH\AuthManager\Services\AccessGroupHierarchy;
use PHPUnit\Framework\TestCase;

/** The pure graph rules behind nested groups. */
class AccessGroupHierarchyTest extends TestCase
{
    public function test_closure_includes_the_start_and_everything_reachable_once(): void
    {
        $edges = [1 => [2], 2 => [3, 4], 4 => [3]];

        $this->assertSame([1, 2, 3, 4], AccessGroupHierarchy::closure($edges, [1]));
        $this->assertSame([2, 3, 4], AccessGroupHierarchy::closure($edges, [2]));
        $this->assertSame([3], AccessGroupHierarchy::closure($edges, [3]));
        $this->assertSame([], AccessGroupHierarchy::closure($edges, []));
    }

    public function test_closure_terminates_on_a_loop(): void
    {
        $this->assertSame([1, 2], AccessGroupHierarchy::closure([1 => [2], 2 => [1]], [1]));
    }

    public function test_has_cycle_finds_self_direct_and_transitive_loops(): void
    {
        $this->assertFalse(AccessGroupHierarchy::hasCycle([]));
        $this->assertFalse(AccessGroupHierarchy::hasCycle([[1, 2], [2, 3], [1, 3]]));
        $this->assertTrue(AccessGroupHierarchy::hasCycle([[1, 1]]));
        $this->assertTrue(AccessGroupHierarchy::hasCycle([[1, 2], [2, 1]]));
        $this->assertTrue(AccessGroupHierarchy::hasCycle([[1, 2], [2, 3], [3, 1]]));
    }
}
