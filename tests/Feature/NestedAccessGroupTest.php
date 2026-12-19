<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessGroupService;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Services\WorkspaceRoleRoster;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Tests\TestCase;

/** A group inside another: its members are members of the outer group too, and groups never loop. */
class NestedAccessGroupTest extends TestCase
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
        DB::purge('nesting-copy-target');
        parent::tearDown();
    }

    public function test_role_roster_requires_both_nested_membership_and_current_application_access(): void
    {
        [$application, $client] = $this->application();
        $member = User::factory()->create(['user_role' => 'user', 'subject' => 'OpaqueMember']);
        $outside = User::factory()->create(['user_role' => 'user']);
        $outer = $this->group('Workspace admins');
        $inner = $this->group('Team', members: [$this->admin, $member, $outside]);
        $this->group('Admitted', clients: [$client], members: [$this->admin, $member]);
        $this->asAdmin()->putJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();
        $read = fn () => app(WorkspaceRoleRoster::class)->members($outer, $application->key, $this->admin->providerSubject());
        DB::flushQueryLog();
        DB::enableQueryLog();
        $this->assertSame([['subject' => 'OpaqueMember', 'name' => $member->name]], $read());
        $queries = DB::getQueryLog();
        DB::disableQueryLog();
        $this->assertStringContainsString('from "users" order by "id"', $queries[0]['query']);
        $member->forceFill(['disabled_at' => now()])->save();
        $this->assertSame([], $read());
        $member->forceFill(['disabled_at' => null])->save();
        $this->asAdmin()->deleteJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();
        $this->assertSame([], $read());
        DB::table('access_groups')->where('id', $outer)->update(['auto_join' => true]);
        $this->expectException(\RuntimeException::class);
        $read();
    }

    public function test_only_an_active_provider_administrator_nests_groups(): void
    {
        $outer = $this->group('Staff');
        $inner = $this->group('Finance');
        $person = User::factory()->create(['user_role' => 'user']);

        $this->actingAs($person)->putJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertForbidden();
        $this->assertSame(0, DB::table('access_group_nestings')->count());
    }

    public function test_members_of_a_nested_group_get_the_outer_groups_applications_until_it_is_taken_out(): void
    {
        $clientId = $this->client();
        $person = User::factory()->create(['user_role' => 'user']);
        $outer = $this->group('Staff', clients: [$clientId]);
        $inner = $this->group('Finance', members: [$person]);
        $this->assertFalse($this->allows($person, $clientId));

        $this->asAdmin()->putJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk()
            ->assertJsonPath('group.member_group_ids', [$inner])
            ->assertJsonPath('group.member_ids', [])
            ->assertJsonPath('group.effective_member_count', 1);

        $this->assertTrue($this->allows($person, $clientId));
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $person->id, 'oauth_client_id' => $clientId, 'direct' => false]);
        $this->assertDatabaseHas('auth_audit_log', ['acting_user_id' => $this->admin->id, 'event' => AccessGroupService::EVENT_GROUP_NESTED]);
        $token = $this->accessToken($person, $clientId);

        $this->asAdmin()->deleteJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk()->assertJsonPath('group.member_group_ids', []);

        $this->assertFalse($this->allows($person, $clientId));
        $this->assertDatabaseMissing('oauth_client_grants', ['subject' => $person->id, 'oauth_client_id' => $clientId]);
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => true]);
        $this->assertDatabaseHas('auth_audit_log', ['event' => AccessGroupService::EVENT_GROUP_UNNESTED]);
    }

    public function test_a_deny_for_the_outer_group_takes_access_away_on_nesting_and_both_directions_are_audited(): void
    {
        $clientId = $this->client();
        $key = $this->applicationOf($clientId)->key;
        $person = User::factory()->create(['user_role' => 'user']);
        $this->asAdmin()->putJson("/api/admin/applications/{$key}/access/entries", ['principal' => 'all_users', 'effect' => 'allow'])->assertOk();
        $outer = $this->group('Contractors');
        $this->asAdmin()->putJson("/api/admin/applications/{$key}/access/entries", ['principal' => 'group', 'group_id' => $outer, 'effect' => 'deny'])->assertOk();
        $inner = $this->group('Finance', members: [$person]);
        $this->assertTrue($this->allows($person, $clientId));

        $this->asAdmin()->putJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();

        $this->assertFalse($this->allows($person, $clientId));
        $nested = $this->lastAudit(AccessGroupService::EVENT_GROUP_NESTED);
        $this->assertSame([], $nested['granted_subjects']);
        $this->assertSame([(string) $person->id], $nested['revoked_subjects']);
        $this->assertSame([$clientId], $this->lastAudit('directory_client_revoked', $person)['oauth_client_ids']);

        $this->asAdmin()->deleteJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();

        $this->assertTrue($this->allows($person, $clientId));
        $unnested = $this->lastAudit(AccessGroupService::EVENT_GROUP_UNNESTED);
        $this->assertSame([(string) $person->id], $unnested['granted_subjects']);
        $this->assertSame([], $unnested['revoked_subjects']);
        $this->assertSame([$clientId], $this->lastAudit('directory_client_granted', $person)['oauth_client_ids']);

        // The same holds for a person added to the denied group and taken out again.
        $this->asAdmin()->putJson("/api/admin/groups/{$outer}/members/{$person->id}")->assertOk();
        $this->assertFalse($this->allows($person, $clientId));
        $added = $this->lastAudit(AccessGroupService::EVENT_MEMBER_ADDED, $person);
        $this->assertSame([], $added['granted_oauth_client_ids']);
        $this->assertSame([$clientId], $added['revoked_oauth_client_ids']);

        $this->asAdmin()->deleteJson("/api/admin/groups/{$outer}/members/{$person->id}")->assertOk();
        $this->assertTrue($this->allows($person, $clientId));
        $removed = $this->lastAudit(AccessGroupService::EVENT_MEMBER_REMOVED, $person);
        $this->assertSame([$clientId], $removed['granted_oauth_client_ids']);
        $this->assertSame([], $removed['revoked_oauth_client_ids']);
    }

    public function test_nesting_reaches_any_depth_and_follows_later_membership_changes(): void
    {
        $clientId = $this->client();
        $top = $this->group('Everyone at work', clients: [$clientId]);
        $middle = $this->group('Staff');
        $bottom = $this->group('Finance');
        $this->asAdmin()->putJson("/api/admin/groups/{$top}/groups/{$middle}")->assertOk();
        $this->asAdmin()->putJson("/api/admin/groups/{$middle}/groups/{$bottom}")->assertOk();
        $person = User::factory()->create(['user_role' => 'user']);

        $this->asAdmin()->putJson("/api/admin/groups/{$bottom}/members/{$person->id}")->assertOk();
        $this->assertTrue($this->allows($person, $clientId));

        $this->asAdmin()->deleteJson("/api/admin/groups/{$bottom}/members/{$person->id}")->assertOk();
        $this->assertFalse($this->allows($person, $clientId));

        // An application added to the top group later reaches people nested two levels down.
        $this->asAdmin()->putJson("/api/admin/groups/{$bottom}/members/{$person->id}")->assertOk();
        $later = $this->client('Later Application');
        $this->allowGroup($top, $later);
        $this->assertTrue($this->allows($person, $later));
    }

    public function test_leaving_through_one_path_keeps_access_another_path_still_gives(): void
    {
        $clientId = $this->client();
        $person = User::factory()->create(['user_role' => 'user']);
        $outer = $this->group('Staff', clients: [$clientId], members: [$person]);
        $inner = $this->group('Finance', members: [$person]);
        $this->asAdmin()->putJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();

        $this->asAdmin()->deleteJson("/api/admin/groups/{$outer}/members/{$person->id}")->assertOk();
        $this->assertTrue($this->allows($person, $clientId), 'Still in Staff through Finance.');

        $this->asAdmin()->deleteJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();
        $this->assertFalse($this->allows($person, $clientId));
    }

    public function test_a_group_is_never_inside_itself_or_in_a_loop(): void
    {
        $a = $this->group('A');
        $b = $this->group('B');
        $c = $this->group('C');
        $this->asAdmin()->putJson("/api/admin/groups/{$a}/groups/{$b}")->assertOk();
        $this->asAdmin()->putJson("/api/admin/groups/{$b}/groups/{$c}")->assertOk();

        $this->asAdmin()->putJson("/api/admin/groups/{$a}/groups/{$a}")->assertUnprocessable()->assertJsonValidationErrors('group');
        $this->asAdmin()->putJson("/api/admin/groups/{$b}/groups/{$a}")->assertUnprocessable()->assertJsonValidationErrors('group');
        $this->asAdmin()->putJson("/api/admin/groups/{$c}/groups/{$a}")->assertUnprocessable()->assertJsonValidationErrors('group');

        $this->assertSame(2, DB::table('access_group_nestings')->count());
        // Already inside, deeper: allowed, and adding it again changes nothing.
        $this->asAdmin()->putJson("/api/admin/groups/{$a}/groups/{$c}")->assertOk();
        $this->asAdmin()->putJson("/api/admin/groups/{$a}/groups/{$c}")->assertOk();
        $this->assertSame(3, DB::table('access_group_nestings')->count());
    }

    public function test_deleting_either_group_ends_the_nesting_and_what_only_it_gave(): void
    {
        $clientId = $this->client();
        $person = User::factory()->create(['user_role' => 'user']);
        $outer = $this->group('Staff', clients: [$clientId]);
        $inner = $this->group('Finance', members: [$person]);
        $this->asAdmin()->putJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();

        $this->asAdmin()->deleteJson("/api/admin/groups/{$inner}")->assertNoContent();
        $this->assertFalse($this->allows($person, $clientId));
        $this->assertSame(0, DB::table('access_group_nestings')->count());

        $inner = $this->group('Finance', members: [$person]);
        $this->asAdmin()->putJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();
        $this->assertTrue($this->allows($person, $clientId));

        $this->asAdmin()->deleteJson("/api/admin/groups/{$outer}")->assertNoContent();
        $this->assertFalse($this->allows($person, $clientId));
        $this->assertSame(0, DB::table('access_group_nestings')->count());
    }

    public function test_an_access_list_entry_for_a_group_covers_the_groups_inside_it(): void
    {
        [$application, $clientId] = $this->application();
        $person = User::factory()->create(['user_role' => 'user']);
        $outer = $this->group('Staff');
        $inner = $this->group('Finance', members: [$person]);
        $this->asAdmin()->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'group', 'group_id' => $outer, 'effect' => 'allow'])->assertOk();
        $this->assertFalse($this->allows($person, $clientId));

        $this->asAdmin()->putJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();
        $this->assertTrue($this->allows($person, $clientId));
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $person->id, 'oauth_client_id' => $clientId]);

        $this->asAdmin()->deleteJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();
        $this->assertFalse($this->allows($person, $clientId));
        $this->assertDatabaseMissing('oauth_client_grants', ['subject' => $person->id, 'oauth_client_id' => $clientId]);
    }

    public function test_a_deny_on_an_outer_group_reaches_members_of_the_groups_inside_it(): void
    {
        [$application, $clientId] = $this->application();
        $person = User::factory()->create(['user_role' => 'user']);
        $outer = $this->group('Suspended');
        $inner = $this->group('Contractors', members: [$person]);
        $this->asAdmin()->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'person', 'subject' => $person->id, 'effect' => 'allow'])->assertOk();
        $this->asAdmin()->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'group', 'group_id' => $outer, 'effect' => 'deny'])->assertOk();
        $this->assertTrue($this->allows($person, $clientId));

        $this->asAdmin()->putJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();
        $this->assertFalse($this->allows($person, $clientId));
    }

    public function test_the_directory_lists_nested_members_and_names_inherited_groups(): void
    {
        $direct = User::factory()->create(['user_role' => 'user', 'name' => 'Avery Direct']);
        $nested = User::factory()->create(['user_role' => 'user', 'name' => 'Blake Nested']);
        $outer = $this->group('Staff', members: [$direct]);
        $inner = $this->group('Finance', members: [$nested]);
        $this->asAdmin()->putJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();

        $everyone = $this->asAdmin()->getJson("/api/admin/users?group={$outer}")->assertOk()->json('users');
        $this->assertSame([$direct->id, $nested->id], array_column($everyone, 'id'));
        $own = $this->asAdmin()->getJson("/api/admin/users?group={$outer}&direct=1")->assertOk()->json('users');
        $this->assertSame([$direct->id], array_column($own, 'id'));

        $this->assertSame([$inner], $everyone[1]['group_ids']);
        $this->assertSame([$outer], $everyone[1]['inherited_group_ids']);
        $this->assertSame([], $everyone[0]['inherited_group_ids']);

        $groups = collect($this->asAdmin()->getJson('/api/admin/groups')->assertOk()->json('groups'))->keyBy('id');
        $this->assertSame([$inner], $groups[$outer]['member_group_ids']);
        $this->assertSame(1, $groups[$outer]['member_count']);
        $this->assertSame(2, $groups[$outer]['effective_member_count']);
    }

    public function test_a_directory_copy_carries_nesting(): void
    {
        $clientId = $this->client();
        $person = User::factory()->create(['user_role' => 'user']);
        $outer = $this->group('Staff', clients: [$clientId]);
        $inner = $this->group('Finance', members: [$person]);
        $this->asAdmin()->putJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();
        $archive = $this->archive();

        $this->importToFreshTarget($archive['checksum'], $archive['payload']);

        $this->assertDatabaseHas('access_group_nestings', ['access_group_id' => $outer, 'member_group_id' => $inner], 'nesting-copy-target');
        $this->assertTrue($this->allows($person, $clientId));
    }

    public function test_a_version_6_archive_imports_with_no_group_inside_another(): void
    {
        $outer = $this->group('Staff');
        $inner = $this->group('Finance');
        $this->assertNotSame($outer, $inner);
        $snapshot = app(DirectoryTransfer::class)->snapshot();
        unset($snapshot['tables']['access_group_nestings'], $snapshot['sequence_floors']['access_group_nestings']);
        $bytes = json_encode($snapshot, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $archive = DirectoryArchive::decode(json_encode(['format' => DirectoryArchive::FORMAT, 'version' => 6, 'sha256' => hash('sha256', $bytes), 'payload' => base64_encode($bytes)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));

        $this->assertSame([], $archive['payload']['tables']['access_group_nestings']);
        $this->importToFreshTarget($archive['checksum'], $archive['payload']);

        $this->assertDatabaseCount('access_group_nestings', 0, 'nesting-copy-target');
        $this->assertDatabaseCount('access_groups', 2, 'nesting-copy-target');
    }

    public function test_an_archive_that_nests_groups_in_a_loop_is_refused(): void
    {
        $a = $this->group('A');
        $b = $this->group('B');
        $this->asAdmin()->putJson("/api/admin/groups/{$a}/groups/{$b}")->assertOk();
        $payload = $this->archive()['payload'];
        $row = $payload['tables']['access_group_nestings'][0];
        // Add B containing A, packed as the archive packs every row.
        $loop = DirectoryArchive::packRow(['id' => '2', 'access_group_id' => (string) $b, 'member_group_id' => (string) $a, 'created_at' => null, 'updated_at' => null]);
        $this->assertSame(array_keys($row), array_keys($loop));
        $payload['tables']['access_group_nestings'][] = $loop;
        $payload['sequence_floors']['access_group_nestings'] = 3;

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('loop');
        $this->importToFreshTarget('nesting-loop', $payload);
    }

    /** @return array{checksum: string, payload: array<string, mixed>} */
    private function archive(): array
    {
        config(['app.url' => 'https://id.example.test', 'bherila-auth.passkeys.rp_id' => 'example.test']);

        return DirectoryArchive::decode(DirectoryArchive::encode(app(DirectoryTransfer::class)->snapshot()));
    }

    /** @param array<string, mixed> $payload */
    private function importToFreshTarget(string $checksum, array $payload): void
    {
        config(['app.url' => 'https://id.example.test', 'bherila-auth.passkeys.rp_id' => 'example.test']);
        config(['database.connections.nesting-copy-target' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '', 'foreign_key_constraints' => true]]);
        DB::setDefaultConnection('nesting-copy-target');
        config(['passport.connection' => 'nesting-copy-target']);
        $this->artisan('migrate', ['--database' => 'nesting-copy-target', '--force' => true])->assertSuccessful()->run();
        app(DirectoryTransfer::class)->import($checksum, $payload, true);
    }

    /** @return array<string, mixed> the metadata of the latest event of this kind */
    private function lastAudit(string $event, ?User $person = null): array
    {
        $row = AuthAuditLog::query()->where('event', $event)
            ->when($person !== null, static fn ($query) => $query->where('user_id', $person->id))
            ->latest('id')->first();
        $this->assertInstanceOf(AuthAuditLog::class, $row, "No {$event} event");

        return (array) $row->metadata;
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
            $this->allowGroup($id, $clientId);
        }
        foreach ($members as $member) {
            $this->asAdmin()->putJson("/api/admin/groups/{$id}/members/{$member->id}")->assertOk();
        }

        return $id;
    }

    /** @return array{0: RegisteredApplication, 1: string} */
    private function application(): array
    {
        $clientId = $this->client();

        return [$this->applicationOf($clientId), $clientId];
    }

    /** Give the group an allow entry on the access list of the client's application. */
    private function allowGroup(int $group, string $clientId): void
    {
        $key = $this->applicationOf($clientId)->key;
        $this->asAdmin()->putJson("/api/admin/applications/{$key}/access/entries", ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow'])->assertOk();
    }

    private function applicationOf(string $clientId): RegisteredApplication
    {
        $application = app(ApplicationAccessLists::class)->governing($clientId);
        $this->assertInstanceOf(RegisteredApplication::class, $application);

        return $application;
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
