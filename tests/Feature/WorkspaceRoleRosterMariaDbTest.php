<?php

namespace Tests\Feature;

use BWH\AuthManager\Services\WorkspaceRoleRoster;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\TestWith;
use RuntimeException;
use Tests\TestCase;

#[Group('mariadb')]
class WorkspaceRoleRosterMariaDbTest extends TestCase
{
    #[TestWith(['mysql'])]
    #[TestWith(['mariadb'])]
    public function test_roster_rejects_a_surrounding_transaction_before_reading_the_directory(string $driver): void
    {
        DB::setDefaultConnection($driver);
        $this->assertSame($driver, DB::getDriverName());

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Read the roster outside any existing transaction.');
        DB::transaction(function (): void {
            app(WorkspaceRoleRoster::class)->members(1, 'example', 'sponsor');
        });
    }
}
