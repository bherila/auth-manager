<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessGroupService;
use BWH\AuthManager\Services\AccessLists\AccessListAdministration;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\DirectoryAdminService;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\TestCase;

/** A group reaches an application through its entry on that application's access list, expanded into ordinary per-person grants. */
class AccessGroupTest extends TestCase
{
    use RefreshDatabase;

    private User $admin;

    protected function setUp(): void
    {
        parent::setUp();
        $this->admin = User::factory()->create(['user_role' => 'admin']);
    }

    protected function tearDown(): void
    {
        DB::setDefaultConnection('sqlite');
        DB::purge('group-copy-target');
        parent::tearDown();
    }

    public function test_only_an_active_provider_administrator_manages_groups(): void
    {
        $this->getJson('/api/admin/groups')->assertUnauthorized();
        $person = User::factory()->create(['user_role' => 'user']);
        $this->actingAs($person)->getJson('/api/admin/groups')->assertForbidden();
        $this->actingAs($person)->postJson('/api/admin/groups', ['name' => 'Staff', 'description' => null])->assertForbidden();
        $this->assertSame(0, DB::table('access_groups')->count());
    }

    public function test_joining_a_group_grants_its_applications_and_leaving_revokes_them_with_their_tokens(): void
    {
        $clientId = $this->client();
        $person = User::factory()->create(['user_role' => 'user']);
        $group = $this->group('Staff', clients: [$clientId]);

        $this->asAdmin()->putJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk()->assertJsonPath('group.member_ids', [$person->id]);

        $this->assertTrue($this->allows($person, $clientId));
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $person->id, 'oauth_client_id' => $clientId, 'direct' => false]);
        $this->assertDatabaseHas('auth_audit_log', ['user_id' => $person->id, 'acting_user_id' => $this->admin->id, 'event' => AccessGroupService::EVENT_MEMBER_ADDED]);
        $token = $this->accessToken($person, $clientId);

        $this->asAdmin()->deleteJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk()->assertJsonPath('group.member_ids', []);

        $this->assertFalse($this->allows($person, $clientId));
        $this->assertDatabaseMissing('oauth_client_grants', ['subject' => $person->id, 'oauth_client_id' => $clientId]);
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => true]);
        $this->assertDatabaseHas('auth_audit_log', ['user_id' => $person->id, 'event' => AccessGroupService::EVENT_MEMBER_REMOVED]);
    }

    public function test_a_direct_grant_survives_leaving_a_group_that_also_grants_the_application(): void
    {
        $clientId = $this->client();
        $person = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $person->id, $clientId);
        $group = $this->group('Staff', clients: [$clientId], members: [$person]);
        $token = $this->accessToken($person, $clientId);

        $this->asAdmin()->deleteJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk();

        $this->assertTrue($this->allows($person, $clientId));
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $person->id, 'oauth_client_id' => $clientId, 'direct' => true]);
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => false]);
    }

    public function test_removing_a_direct_grant_keeps_access_a_group_still_gives(): void
    {
        $clientId = $this->client();
        $person = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $person->id, $clientId);
        $group = $this->group('Staff', clients: [$clientId], members: [$person]);
        $token = $this->accessToken($person, $clientId);

        $this->asAdmin()->deleteJson("/api/admin/users/{$person->id}/clients/{$clientId}")
            ->assertOk()
            ->assertJsonPath('user.client_ids', [$clientId])
            ->assertJsonPath('user.direct_client_ids', [])
            ->assertJsonPath('user.group_ids', [$group]);

        $this->assertTrue($this->allows($person, $clientId), 'The group still grants the application.');
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => false]);
        $this->assertDatabaseHas('auth_audit_log', ['user_id' => $person->id, 'event' => DirectoryAdminService::EVENT_CLIENT_REVOKED]);

        $this->asAdmin()->deleteJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk();

        $this->assertFalse($this->allows($person, $clientId));
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => true]);
    }

    public function test_a_group_only_grant_cannot_be_revoked_as_a_direct_grant(): void
    {
        $clientId = $this->client();
        $person = User::factory()->create(['user_role' => 'user']);
        $this->group('Staff', clients: [$clientId], members: [$person]);

        $this->assertFalse(app(OAuthClientGrantService::class)->revoke((string) $person->id, $clientId));
        $this->assertTrue($this->allows($person, $clientId));
    }

    public function test_a_direct_grant_on_group_access_is_recorded_as_direct(): void
    {
        $clientId = $this->client();
        $person = User::factory()->create(['user_role' => 'user']);
        $this->group('Staff', clients: [$clientId], members: [$person]);

        $this->recentlySignedIn($this->admin)->putJson("/api/admin/users/{$person->id}/clients/{$clientId}")
            ->assertOk()
            ->assertJsonPath('user.direct_client_ids', [$clientId]);

        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $person->id, 'oauth_client_id' => $clientId, 'direct' => true]);
        $this->assertSame(1, DB::table('oauth_client_grants')->where('subject', $person->id)->count());
    }

    public function test_leaving_one_of_two_groups_for_the_same_application_keeps_access(): void
    {
        $clientId = $this->client();
        $person = User::factory()->create(['user_role' => 'user']);
        $staff = $this->group('Staff', clients: [$clientId], members: [$person]);
        $this->group('Clients', clients: [$clientId], members: [$person]);

        $this->asAdmin()->deleteJson("/api/admin/groups/{$staff}/members/{$person->id}")->assertOk();

        $this->assertTrue($this->allows($person, $clientId));
    }

    public function test_adding_and_removing_an_application_changes_every_member(): void
    {
        $clientId = $this->client();
        $first = User::factory()->create(['user_role' => 'user']);
        $second = User::factory()->create(['user_role' => 'user']);
        $direct = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $direct->id, $clientId);
        $group = $this->group('Staff', members: [$first, $second, $direct]);
        $key = $this->applicationOf($clientId)->key;

        $this->asAdmin()->putJson("/api/admin/applications/{$key}/access/entries", ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow'])
            ->assertOk()
            ->assertJsonCount(2, 'changed.granted');

        $this->assertTrue($this->allows($first, $clientId));
        $this->assertTrue($this->allows($second, $clientId));
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $first->id, 'oauth_client_id' => $clientId, 'direct' => false]);
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $direct->id, 'oauth_client_id' => $clientId, 'direct' => true]);
        $this->assertDatabaseHas('auth_audit_log', ['user_id' => null, 'event' => AccessListAdministration::EVENT_ENTRY_SET]);

        $entry = (int) ApplicationAccessEntry::query()->where('access_group_id', $group)->value('id');
        $this->asAdmin()->deleteJson("/api/admin/applications/{$key}/access/entries/{$entry}")->assertOk();

        $this->assertFalse($this->allows($first, $clientId));
        $this->assertFalse($this->allows($second, $clientId));
        $this->assertTrue($this->allows($direct, $clientId), 'A direct grant is independent of the group.');
    }

    public function test_deleting_a_group_revokes_what_only_it_granted(): void
    {
        $clientId = $this->client();
        $member = User::factory()->create(['user_role' => 'user']);
        $direct = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $direct->id, $clientId);
        $group = $this->group('Staff', clients: [$clientId], members: [$member, $direct]);
        $token = $this->accessToken($member, $clientId);

        $this->asAdmin()->deleteJson("/api/admin/groups/{$group}")->assertNoContent();

        $this->assertSame(0, DB::table('access_groups')->count());
        $this->assertSame(0, DB::table('access_group_members')->count());
        $this->assertFalse($this->allows($member, $clientId));
        $this->assertTrue($this->allows($direct, $clientId));
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => true]);
        $this->assertDatabaseHas('auth_audit_log', ['user_id' => null, 'event' => AccessGroupService::EVENT_GROUP_DELETED]);
    }

    public function test_test_logins_and_duplicate_names_are_refused(): void
    {
        $group = $this->group('Staff');
        $synthetic = User::factory()->make(['email' => 'synthetic@example.test', 'user_role' => 'user']);
        $synthetic->forceFill(['is_test_login' => true, 'test_login_expires_at' => now()->addHour()])->save();

        $this->asAdmin()->putJson("/api/admin/groups/{$group}/members/{$synthetic->id}")->assertUnprocessable()->assertJsonValidationErrors('user');
        $this->asAdmin()->postJson('/api/admin/groups', ['name' => 'Staff', 'description' => null])->assertUnprocessable()->assertJsonValidationErrors('name');
        $this->assertSame(0, DB::table('access_group_members')->count());
    }

    public function test_the_group_lists_the_applications_it_reaches_and_a_deny_on_a_group_containing_it(): void
    {
        $allowedClient = $this->client('Allowed Application');
        $deniedClient = $this->client('Denied Application');
        $inner = $this->group('Finance', clients: [$allowedClient]);
        $outer = $this->group('Suspended');
        $this->asAdmin()->putJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();
        $denied = $this->applicationOf($deniedClient);
        $this->asAdmin()->putJson("/api/admin/applications/{$denied->key}/access/entries", ['principal' => 'group', 'group_id' => $outer, 'effect' => 'deny'])->assertOk();
        $allowed = $this->applicationOf($allowedClient);

        $groups = collect($this->asAdmin()->getJson('/api/admin/groups')->assertOk()->json('groups'))->keyBy('id');

        $this->assertArrayNotHasKey('client_ids', $groups[$inner]);
        $this->assertSame([
            ['key' => $allowed->key, 'name' => 'Allowed Application', 'effect' => 'allow', 'via_group_id' => null, 'via_group_name' => null],
            ['key' => $denied->key, 'name' => 'Denied Application', 'effect' => 'deny', 'via_group_id' => $outer, 'via_group_name' => 'Suspended'],
        ], $groups[$inner]['applications']);
        $this->assertSame([
            ['key' => $denied->key, 'name' => 'Denied Application', 'effect' => 'deny', 'via_group_id' => null, 'via_group_name' => null],
        ], $groups[$outer]['applications']);
    }

    public function test_a_new_or_renamed_group_cannot_take_a_built_in_name(): void
    {
        foreach (['Everyone', '  authenticated   USERS ', 'administrators', 'All Users'] as $name) {
            $this->asAdmin()->postJson('/api/admin/groups', ['name' => $name, 'description' => null])
                ->assertUnprocessable()
                ->assertJsonValidationErrors('name');
        }
        $group = $this->group('Staff');
        $this->asAdmin()->patchJson("/api/admin/groups/{$group}", ['name' => 'Everyone', 'description' => null])
            ->assertUnprocessable()
            ->assertJsonValidationErrors('name');
        $this->assertSame(['Staff'], AccessGroup::query()->pluck('name')->all());

        // A group that already has one keeps it, and can still change its description.
        $existing = AccessGroup::query()->create(['name' => 'Administrators'])->id;
        $this->asAdmin()->patchJson("/api/admin/groups/{$existing}", ['name' => 'Administrators', 'description' => 'Older than the rule'])
            ->assertOk()
            ->assertJsonPath('group.description', 'Older than the rule');
    }

    public function test_a_group_can_be_renamed_and_described(): void
    {
        $group = $this->group('Staff');

        $this->asAdmin()->patchJson("/api/admin/groups/{$group}", ['name' => 'Office staff', 'description' => '  Everyone in the office  '])
            ->assertOk()
            ->assertJsonPath('group.name', 'Office staff')
            ->assertJsonPath('group.description', 'Everyone in the office');
        $this->assertDatabaseHas('auth_audit_log', ['event' => AccessGroupService::EVENT_GROUP_UPDATED]);
    }

    public function test_a_directory_copy_carries_groups_and_which_grants_are_direct(): void
    {
        config(['app.url' => 'https://id.example.test', 'bherila-auth.passkeys.rp_id' => 'example.test']);
        $clientId = $this->client();
        $member = User::factory()->create(['user_role' => 'user']);
        $direct = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $direct->id, $clientId);
        $group = $this->group('Staff', clients: [$clientId], members: [$member]);
        $archive = DirectoryArchive::decode(DirectoryArchive::encode(app(DirectoryTransfer::class)->snapshot()));

        config(['database.connections.group-copy-target' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '', 'foreign_key_constraints' => true]]);
        DB::setDefaultConnection('group-copy-target');
        config(['passport.connection' => 'group-copy-target']);
        $this->artisan('migrate', ['--database' => 'group-copy-target', '--force' => true])->assertSuccessful();
        app(DirectoryTransfer::class)->import($archive['checksum'], $archive['payload'], true);

        $this->assertDatabaseHas('access_groups', ['id' => $group, 'name' => 'Staff'], 'group-copy-target');
        $this->assertDatabaseHas('access_group_members', ['access_group_id' => $group, 'subject' => $member->id], 'group-copy-target');
        $this->assertDatabaseHas('application_access_entries', ['access_group_id' => $group, 'effect' => 'allow'], 'group-copy-target');
        $this->assertDatabaseCount('access_group_clients', 0, 'group-copy-target');
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $member->id, 'oauth_client_id' => $clientId, 'direct' => false], 'group-copy-target');
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $direct->id, 'oauth_client_id' => $clientId, 'direct' => true], 'group-copy-target');
    }

    private function asAdmin(): self
    {
        return $this->actingAs($this->admin);
    }

    /**
     * @param  list<string>  $clients  each client's application gets an allow entry for the group
     * @param  list<User>  $members
     */
    private function group(string $name, array $clients = [], array $members = []): int
    {
        $id = (int) $this->asAdmin()->postJson('/api/admin/groups', ['name' => $name, 'description' => null])
            ->assertCreated()
            ->json('group.id');
        foreach ($clients as $clientId) {
            $key = $this->applicationOf($clientId)->key;
            $this->asAdmin()->putJson("/api/admin/applications/{$key}/access/entries", ['principal' => 'group', 'group_id' => $id, 'effect' => 'allow'])->assertOk();
        }
        foreach ($members as $member) {
            $this->asAdmin()->putJson("/api/admin/groups/{$id}/members/{$member->id}")->assertOk();
        }

        return $id;
    }

    private function allows(User $user, string $clientId): bool
    {
        return app(OAuthClientGrantService::class)->allows((string) $user->id, $clientId);
    }

    /** A client of its own registered application, whose access list starts empty. */
    private function client(string $name = 'Example Application'): string
    {
        $id = (string) Str::uuid();
        DB::table('oauth_clients')->insert([
            'id' => $id,
            'name' => $name,
            'secret' => null,
            'redirect_uris' => json_encode(['https://app.example.test/oauth/callback']),
            'grant_types' => json_encode(['authorization_code', 'refresh_token']),
            'revoked' => false,
            'created_at' => now(),
            'updated_at' => now(),
        ]);
        $application = RegisteredApplication::query()->create([
            'key' => 'example-'.Str::lower(Str::random(6)),
            'name' => $name,
            'launch_url' => 'https://app.example.test',
            'enabled' => true,
        ]);
        $application->forceFill(['access_list_enabled_at' => now()])->save();
        DB::table('registered_application_clients')->insert(['registered_application_id' => $application->id, 'oauth_client_id' => $id]);

        return $id;
    }

    private function applicationOf(string $clientId): RegisteredApplication
    {
        $application = app(ApplicationAccessLists::class)->governing($clientId);
        $this->assertInstanceOf(RegisteredApplication::class, $application);

        return $application;
    }

    private function accessToken(User $user, string $clientId): string
    {
        $id = Str::random(80);
        DB::table('oauth_access_tokens')->insert([
            'id' => $id,
            'user_id' => $user->id,
            'client_id' => $clientId,
            'name' => null,
            'scopes' => '[]',
            'revoked' => false,
            'created_at' => now(),
            'updated_at' => now(),
            'expires_at' => now()->addMinutes(5),
        ]);

        return $id;
    }
}
