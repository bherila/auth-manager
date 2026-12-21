<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\User;
use DateTimeInterface;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\Concerns\RunsProviderSchedule;
use Tests\TestCase;

/** Unused self-registered clients and ended tokens are deleted on a daily schedule. */
final class ScheduledOAuthPruningTest extends TestCase
{
    use RefreshDatabase;
    use RunsProviderSchedule;

    public function test_self_registered_clients_unused_for_the_retention_window_are_deleted(): void
    {
        $stale = $this->client(['dynamically_registered_at' => now()->subDays(31)]);
        $ended = $this->token($stale, expires: now()->subDays(30));
        $recent = $this->client(['dynamically_registered_at' => now()->subDays(29)]);
        $used = $this->client(['dynamically_registered_at' => now()->subDays(90), 'last_used_at' => now()->subDays(29)]);
        $live = $this->client(['dynamically_registered_at' => now()->subDays(90)]);
        $this->token($live, expires: now()->addMinute());
        $administered = $this->client(['created_at' => now()->subYear()]);

        $event = $this->runScheduled('auth-manager:prune-dynamic-clients');

        $this->assertSame('0 0 * * *', $event->expression);
        $this->assertEqualsCanonicalizing([$recent, $used, $live, $administered], PassportClient::query()->pluck('id')->all());
        $this->assertDatabaseMissing('oauth_access_tokens', ['id' => $ended]);
    }

    public function test_a_refused_retention_window_fails_the_scheduled_task(): void
    {
        config(['bherila-auth.oauth_server.dynamic_clients.retention_days' => 0]);
        $stale = $this->client(['dynamically_registered_at' => now()->subDays(31)]);

        $this->assertSame(1, $this->runScheduled('auth-manager:prune-dynamic-clients')->exitCode);
        $this->assertDatabaseHas('oauth_clients', ['id' => $stale]);
    }

    public function test_ended_tokens_are_deleted_and_one_that_can_still_be_refreshed_is_kept(): void
    {
        config(['auth-manager.reconciliation.profile_refresh_days' => 0]);
        $client = $this->client();
        $live = $this->token($client, expires: now()->addMinute());
        $recent = $this->token($client, expires: now()->subDays(6));
        $refreshable = $this->token($client, expires: now()->subDays(8));
        DB::table('oauth_refresh_tokens')->insert(['id' => Str::random(80), 'access_token_id' => $refreshable, 'revoked' => false, 'expires_at' => now()->addHour()]);
        $this->token($client, expires: now()->subDays(8));
        $this->token($client, expires: now()->addMinute(), revoked: true);

        $event = $this->runScheduled('auth-manager:purge-tokens');

        $this->assertSame('30 0 * * *', $event->expression);
        $this->assertEqualsCanonicalizing([$live, $recent, $refreshable], DB::table('oauth_access_tokens')->pluck('id')->all());
    }

    /** @param array<string, mixed> $attributes */
    private function client(array $attributes = []): string
    {
        $id = (string) Str::uuid();
        PassportClient::query()->forceCreate([
            'id' => $id, 'name' => 'Synthetic client', 'grant_types' => ['authorization_code', 'refresh_token'],
            'redirect_uris' => ['https://app.example.test/oauth/callback'], 'revoked' => false, ...$attributes,
        ]);

        return $id;
    }

    private function token(string $client, DateTimeInterface $expires, bool $revoked = false): string
    {
        $id = Str::random(80);
        DB::table('oauth_access_tokens')->insert([
            'id' => $id, 'user_id' => User::factory()->create()->id, 'client_id' => $client, 'scopes' => '[]',
            'revoked' => $revoked, 'created_at' => $expires, 'updated_at' => $expires, 'expires_at' => $expires,
        ]);

        return $id;
    }
}
