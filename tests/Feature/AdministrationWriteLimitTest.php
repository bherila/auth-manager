<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\RateLimiter;
use Tests\TestCase;

/** The default write budgets of the administrator API and an application's access pages. */
final class AdministrationWriteLimitTest extends TestCase
{
    use RefreshDatabase;

    public function test_administrator_writes_share_a_budget_that_reads_never_spend(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $other = User::factory()->create(['user_role' => 'admin']);
        $this->spend('auth-manager.admin-writes', 'admin-writes:'.$admin->id, 299);

        $this->actingAs($admin)->getJson('/api/admin/users')->assertOk();
        $this->actingAs($admin)->postJson('/api/admin/groups')->assertUnprocessable();
        $this->actingAs($admin)->postJson('/api/admin/groups')->assertTooManyRequests()->assertHeader('Retry-After');
        $this->actingAs($admin)->deleteJson("/api/admin/users/{$other->id}")->assertTooManyRequests();
        $this->actingAs($admin)->getJson('/api/admin/users')->assertOk();
        $this->actingAs($other)->postJson('/api/admin/groups')->assertUnprocessable();
    }

    public function test_creating_accounts_has_a_smaller_budget(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        for ($i = 0; $i < 20; $i++) {
            $this->actingAs($admin)->postJson('/api/admin/users')->assertUnprocessable();
        }

        $this->actingAs($admin)->postJson('/api/admin/users')->assertTooManyRequests();
        $this->actingAs($admin)->postJson('/api/admin/groups')->assertUnprocessable();
    }

    public function test_access_page_writes_are_refused_on_the_page_they_came_from(): void
    {
        $person = User::factory()->create(['user_role' => 'user']);
        $this->spend('auth-manager.access-writes', 'access-writes:'.$person->id, 120);

        $this->actingAs($person)->post('/applications/example-app/access/update', ['subject' => 'subject-example'])
            ->assertRedirect('/applications/example-app/access?subject=subject-example')
            ->assertHeader('Retry-After')
            ->assertSessionHas('access_failure', 'Too many requests in a short time, so nothing was changed. Wait a minute, then try again.');
    }

    /** Count requests against a named limiter's bucket, as ThrottleRequests keys it. */
    private function spend(string $limiter, string $key, int $requests): void
    {
        RateLimiter::increment(md5($limiter.$key), 60, $requests);
    }
}
