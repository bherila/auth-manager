<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\LegacyAccessUpgrade;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\TestCase;

/**
 * Access lists are the only access model: a directory that still holds grants and group links
 * is moved onto lists without changing who may sign in (docs/application-access-lists.md).
 */
class LegacyAccessUpgradeTest extends TestCase
{
    use RefreshDatabase;

    public function test_every_application_gets_a_list_built_from_its_grants_and_group_links_and_nobody_loses_access(): void
    {
        [$application, $clientId] = $this->legacyApplication('crm');
        $direct = User::factory()->create(['user_role' => 'user']);
        $member = User::factory()->create(['user_role' => 'user']);
        $outsider = User::factory()->create(['user_role' => 'user']);
        $group = $this->legacyGroup('Staff', [$member], [$clientId]);
        $this->legacyGrant($direct, $clientId, direct: true);
        $this->legacyGrant($member, $clientId, direct: false);

        $upgrade = app(LegacyAccessUpgrade::class);
        $this->assertTrue($upgrade->pending());
        $result = $upgrade->run();

        $this->assertSame([['key' => 'crm', 'entries' => 2, 'everyone' => false, 'granted' => 0, 'revoked' => 0]], $result['applications']);
        $this->assertNotNull($application->fresh()->access_list_enabled_at);
        $this->assertDatabaseHas('application_access_entries', ['registered_application_id' => $application->id, 'principal_key' => 'person:'.$direct->id, 'effect' => 'allow', 'source' => 'migration']);
        $this->assertDatabaseHas('application_access_entries', ['registered_application_id' => $application->id, 'principal_key' => 'group:'.$group->id, 'effect' => 'allow', 'source' => 'migration']);
        $this->assertSame(0, DB::table('access_group_clients')->count());
        $this->assertTrue($this->allows($direct, $clientId));
        $this->assertTrue($this->allows($member, $clientId));
        $this->assertFalse($this->allows($outsider, $clientId));
        $this->assertDatabaseHas('auth_audit_log', ['event' => LegacyAccessUpgrade::EVENT_ACTIVATED]);
        $this->assertFalse($upgrade->pending());

        // The group now reaches the application through its entry: leaving it takes access away.
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->actingAs($admin)->deleteJson("/api/admin/groups/{$group->id}/members/{$member->id}")->assertOk();
        $this->assertFalse($this->allows($member, $clientId));
    }

    public function test_an_application_with_sign_up_keeps_it_open_by_allowing_everyone(): void
    {
        [$application, $clientId] = $this->legacyApplication('shop');
        config(['auth-manager.application_registration.applications' => ['shop']]);
        $existing = User::factory()->create(['user_role' => 'user']);

        $result = app(LegacyAccessUpgrade::class)->run();

        $this->assertTrue($result['applications'][0]['everyone']);
        $this->assertDatabaseHas('application_access_entries', ['registered_application_id' => $application->id, 'principal_key' => ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_EVERYONE), 'effect' => 'allow']);
        // Everyone also allows every existing account: the one access change the upgrade makes.
        $this->assertTrue($this->allows($existing, $clientId));
    }

    public function test_group_links_to_unregistered_clients_become_direct_grants(): void
    {
        $clientId = $this->client();
        $member = User::factory()->create(['user_role' => 'user']);
        $this->legacyGroup('Contractors', [$member], [$clientId]);
        $this->legacyGrant($member, $clientId, direct: false);

        $result = app(LegacyAccessUpgrade::class)->run();

        $this->assertSame(1, $result['links_retired']);
        $this->assertSame(1, $result['grants_kept']);
        $this->assertSame(0, DB::table('access_group_clients')->count());
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $member->id, 'oauth_client_id' => $clientId, 'direct' => true]);
        $this->assertTrue($this->allows($member, $clientId));
        $this->assertDatabaseHas('auth_audit_log', ['event' => LegacyAccessUpgrade::EVENT_LINKS_RETIRED]);
    }

    public function test_an_upgraded_application_is_left_alone(): void
    {
        [$application] = $this->legacyApplication('upgraded');
        $application->forceFill(['access_list_enabled_at' => now()])->save();
        config(['auth-manager.application_registration.applications' => ['upgraded']]);

        $this->assertFalse(app(LegacyAccessUpgrade::class)->pending());
        $this->assertSame([], app(LegacyAccessUpgrade::class)->run()['applications']);
        $this->assertSame(0, ApplicationAccessEntry::query()->count());
    }

    public function test_the_migration_runs_the_upgrade_and_the_command_reports_nothing_left(): void
    {
        [$application, $clientId] = $this->legacyApplication('legacy');
        $person = User::factory()->create(['user_role' => 'user']);
        $this->legacyGrant($person, $clientId, direct: true);

        $migration = require dirname(__DIR__, 2).'/database/migrations/2026_12_17_000000_move_every_application_onto_its_access_list.php';
        $migration->up();

        $this->assertNotNull($application->fresh()->access_list_enabled_at);
        $this->assertTrue($this->allows($person, $clientId));
        $this->artisan('auth-manager:access-lists', ['action' => 'upgrade'])
            ->expectsOutputToContain('Every registered application has its access list')
            ->assertSuccessful();
    }

    public function test_mapping_a_client_to_an_application_keeps_everyone_who_already_held_it(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $holder = User::factory()->create(['user_role' => 'user']);
        $outsider = User::factory()->create(['user_role' => 'user']);
        $client = $this->staticClient();
        app(OAuthClientGrantService::class)->grant((string) $holder->id, $client->id);

        $created = $this->actingAs($admin)->postJson('/api/admin/applications', [
            'key' => 'mapped', 'name' => 'Mapped Application', 'launch_url' => 'https://mapped.example.test/start', 'enabled' => true, 'client_ids' => [$client->id],
        ])->assertCreated();

        $application = RegisteredApplication::query()->where('key', 'mapped')->firstOrFail();
        $this->assertNotNull($application->access_list_enabled_at);
        $this->assertDatabaseHas('application_access_entries', ['registered_application_id' => $application->id, 'principal_key' => 'person:'.$holder->id, 'effect' => 'allow', 'source' => 'migration']);
        $this->assertTrue($this->allows($holder, $client->id));
        $this->assertFalse($this->allows($outsider, $client->id));
        $this->assertFalse(app(LegacyAccessUpgrade::class)->pending());

        // A client mapped later brings its holders too.
        $second = $this->staticClient();
        app(OAuthClientGrantService::class)->grant((string) $outsider->id, $second->id);
        $this->actingAs($admin)->putJson('/api/admin/applications/'.$created->json('application.id'), [
            'name' => 'Mapped Application', 'launch_url' => 'https://mapped.example.test/start', 'enabled' => true, 'client_ids' => [$client->id, $second->id],
        ])->assertOk();
        $this->assertTrue($this->allows($outsider, $second->id));
        // The list covers every client of the application.
        $this->assertTrue($this->allows($outsider, $client->id));
        $this->assertTrue($this->allows($holder, $second->id));
    }

    /** @return array{0: RegisteredApplication, 1: string} */
    private function legacyApplication(string $key): array
    {
        $application = RegisteredApplication::query()->create([
            'key' => $key, 'name' => Str::title($key), 'launch_url' => "https://{$key}.example.test", 'enabled' => true,
        ]);
        $application->forceFill(['access_list_enabled_at' => null])->save();
        $clientId = $this->client();
        DB::table('registered_application_clients')->insert(['registered_application_id' => $application->id, 'oauth_client_id' => $clientId]);

        return [$application, $clientId];
    }

    /**
     * @param  list<User>  $members
     * @param  list<string>  $clientIds
     */
    private function legacyGroup(string $name, array $members, array $clientIds): AccessGroup
    {
        $group = AccessGroup::query()->create(['name' => $name, 'description' => null]);
        foreach ($members as $member) {
            DB::table('access_group_members')->insert(['access_group_id' => $group->id, 'subject' => $member->id, 'created_at' => now(), 'updated_at' => now()]);
        }
        foreach ($clientIds as $clientId) {
            DB::table('access_group_clients')->insert(['access_group_id' => $group->id, 'oauth_client_id' => $clientId, 'created_at' => now(), 'updated_at' => now()]);
        }

        return $group;
    }

    private function legacyGrant(User $user, string $clientId, bool $direct): void
    {
        DB::table('oauth_client_grants')->insert(['subject' => $user->id, 'oauth_client_id' => $clientId, 'direct' => $direct, 'created_at' => now(), 'updated_at' => now()]);
    }

    private function allows(User $user, string $clientId): bool
    {
        return app(OAuthClientGrantService::class)->allows((string) $user->id, $clientId);
    }

    private function client(): string
    {
        return $this->staticClient()->id;
    }

    private function staticClient(): PassportClient
    {
        return PassportClient::create([
            'id' => (string) Str::uuid(), 'name' => 'Example Client', 'secret' => 'synthetic-secret',
            'redirect_uris' => ['https://static.example.test/oauth/callback'],
            'grant_types' => ['authorization_code'], 'revoked' => false,
        ]);
    }
}
