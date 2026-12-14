<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class ManageUserRolesTest extends TestCase
{
    use RefreshDatabase;

    public function test_grants_and_revokes_idempotently_and_audits_only_changes(): void
    {
        $user = User::factory()->create(['email' => 'operator@example.test', 'user_role' => 'user,admin']);

        $this->artisan('auth-manager:user-roles', ['user' => 'OPERATOR@example.test', '--add' => ['impersonate:e-sign', 'Support']])
            ->expectsOutputToContain('Added impersonate:e-sign, support; removed none')->assertExitCode(0);
        $this->assertSame(['user', 'admin', 'impersonate:e-sign', 'support'], $user->fresh()->roleNames());

        $this->artisan('auth-manager:user-roles', ['user' => (string) $user->id, '--add' => ['impersonate:e-sign']])
            ->expectsOutputToContain('Unchanged: user, admin, impersonate:e-sign, support')->assertExitCode(0);
        $this->artisan('auth-manager:user-roles', ['user' => (string) $user->id, '--remove' => ['support', 'not-held']])
            ->expectsOutputToContain('Added none; removed support')->assertExitCode(0);
        $this->artisan('auth-manager:user-roles', ['user' => (string) $user->id])
            ->expectsOutputToContain('Roles: user, admin, impersonate:e-sign')->assertExitCode(0);

        $this->assertSame(2, AuthAuditLog::query()->where('event', 'user_roles_changed')->where('user_id', $user->id)->count());
        $this->assertSame(['added' => [], 'removed' => ['support']], AuthAuditLog::query()->where('event', 'user_roles_changed')->latest('id')->first()->metadata);
    }

    public function test_refuses_malformed_roles_unknown_people_and_contradictions(): void
    {
        $user = User::factory()->create(['user_role' => 'user']);

        foreach (['user,admin', 'access-edit:e-sign', 'access-view:', 'access-view:E Sign', ' '] as $role) {
            $this->artisan('auth-manager:user-roles', ['user' => (string) $user->id, '--add' => [$role]])->assertExitCode(2);
        }
        $this->artisan('auth-manager:user-roles', ['user' => (string) $user->id, '--add' => ['admin'], '--remove' => ['admin']])->assertExitCode(2);
        $this->artisan('auth-manager:user-roles', ['user' => 'nobody@example.test', '--add' => ['admin']])->assertExitCode(1);

        $this->assertSame(['user'], $user->fresh()->roleNames());
        $this->assertSame(0, AuthAuditLog::query()->where('event', 'user_roles_changed')->count());
    }

    public function test_delegated_administration_roles_are_refused_and_point_to_the_access_list(): void
    {
        $user = User::factory()->create(['user_role' => 'user,access-manage:example-app']);

        foreach (['access-view:example-app', 'access-manage:*', 'access-directory:example-app', 'access-invite:example-app'] as $role) {
            $this->artisan('auth-manager:user-roles', ['user' => (string) $user->id, '--add' => [$role]])
                ->expectsOutputToContain('access list')->assertExitCode(2);
        }
        $this->assertSame(['user', 'access-manage:example-app'], $user->fresh()->roleNames());

        // A role left over from before can still be taken off.
        $this->artisan('auth-manager:user-roles', ['user' => (string) $user->id, '--remove' => ['access-manage:example-app']])->assertExitCode(0);
        $this->assertSame(['user'], $user->fresh()->roleNames());
    }
}
