<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\AccessLists\DelegatedRolesUpgrade;
use BWH\AuthManager\Support\DelegatedAccessPermissions;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Testing\TestResponse;
use Tests\TestCase;

/**
 * Delegated administration of an application (its access pages) is given on its access list:
 * View access, Administer, Browse people and Invite with roles, evaluated like sign-in.
 */
class DelegatedAdministrationTest extends TestCase
{
    use RefreshDatabase;

    private User $admin;

    private RegisteredApplication $application;

    protected function setUp(): void
    {
        parent::setUp();
        $this->admin = User::factory()->create(['user_role' => 'admin']);
        $this->application = $this->register('example-app');
    }

    public function test_administer_reaches_a_group_and_its_nested_groups_and_a_deny_wins(): void
    {
        $member = User::factory()->create(['user_role' => 'user']);
        $nested = User::factory()->create(['user_role' => 'user']);
        $outer = $this->group('Workspace Admins', members: [$member]);
        $inner = $this->group('Regional Admins', members: [$nested]);
        $this->asAdmin()->putJson("/api/admin/groups/{$outer}/groups/{$inner}")->assertOk();
        $this->assertFalse($this->permissions()->canManage($member, 'example-app'));

        $this->entry(['verb' => 'manage', 'principal' => 'group', 'group_id' => $outer, 'effect' => 'allow'])
            ->assertJsonPath('administration.entries.0.verb', 'manage')
            ->assertJsonPath('administration.entries.0.label', 'Workspace Admins')
            ->assertJsonPath('changed', ['granted' => [], 'revoked' => []]);

        $this->assertTrue($this->permissions()->canManage($member, 'example-app'));
        $this->assertTrue($this->permissions()->canView($nested, 'example-app'));
        $this->assertFalse($this->permissions()->canManage($member, 'other-app'));
        // Administering gives no sign-in: the list's access entries are untouched.
        $this->assertSame(0, ApplicationAccessEntry::query()->where('verb', 'access')->count());

        $this->entry(['verb' => 'manage', 'principal' => 'person', 'subject' => $nested->id, 'effect' => 'deny']);
        $this->assertFalse($this->permissions()->canManage($nested, 'example-app'));
        $this->assertFalse($this->permissions()->canView($nested, 'example-app'));
        $this->assertTrue($this->permissions()->canManage($member, 'example-app'));
        $this->assertDatabaseHas('auth_audit_log', ['event' => 'access_list_entry_set', 'acting_user_id' => $this->admin->id]);
    }

    public function test_browsing_people_and_inviting_with_roles_each_need_administer_too(): void
    {
        $person = User::factory()->create(['user_role' => 'user']);
        foreach (['view', 'directory', 'invite_roles'] as $verb) {
            $this->entry(['verb' => $verb, 'principal' => 'person', 'subject' => $person->id, 'effect' => 'allow']);
        }

        $this->assertTrue($this->permissions()->canView($person, 'example-app'));
        $this->assertFalse($this->permissions()->canManage($person, 'example-app'));
        $this->assertFalse($this->permissions()->canBrowseDirectory($person, 'example-app'));
        $this->assertFalse($this->permissions()->canInvite($person, 'example-app'));

        $this->entry(['verb' => 'manage', 'principal' => 'person', 'subject' => $person->id, 'effect' => 'allow']);
        $this->assertTrue($this->permissions()->canBrowseDirectory($person, 'example-app'));
        $this->assertTrue($this->permissions()->canInvite($person, 'example-app'));
    }

    public function test_administration_is_never_given_to_everyone_or_authenticated_users(): void
    {
        foreach (ApplicationAccessEntry::ADMINISTRATION_VERBS as $verb) {
            foreach (['everyone', 'all_users'] as $principal) {
                $this->asAdmin()->putJson($this->url(), ['verb' => $verb, 'principal' => $principal, 'effect' => 'allow'])
                    ->assertUnprocessable()->assertJsonValidationErrors('principal');
            }
        }
        $this->assertSame(0, ApplicationAccessEntry::query()->count());

        // Provider administrators get it only through a deliberate Administrators entry.
        $other = User::factory()->create(['user_role' => 'admin']);
        $this->assertFalse($this->permissions()->canManage($other, 'example-app'));
        $this->entry(['verb' => 'manage', 'principal' => 'administrators', 'effect' => 'allow']);
        $this->assertTrue($this->permissions()->canManage($other, 'example-app'));
    }

    public function test_the_person_page_and_the_check_say_what_someone_administers(): void
    {
        $person = User::factory()->create(['user_role' => 'user']);
        $this->entry(['verb' => 'manage', 'principal' => 'person', 'subject' => $person->id, 'effect' => 'allow']);
        $this->entry(['verb' => 'directory', 'principal' => 'person', 'subject' => $person->id, 'effect' => 'allow']);

        $this->asAdmin()->getJson("/api/admin/users/{$person->id}/applications")->assertOk()
            ->assertJsonPath('applications.0.key', 'example-app')
            ->assertJsonPath('applications.0.administration', ['manage', 'directory'])
            ->assertJsonPath('applications.0.allowed', false);
        $this->asAdmin()->getJson("{$this->url('')}/effective/{$person->id}")->assertOk()
            ->assertJsonPath('administration', ['manage', 'directory']);
    }

    public function test_an_unregistered_application_is_administered_by_nobody(): void
    {
        $this->assertFalse($this->permissions()->canView($this->admin, 'not-registered'));
    }

    public function test_the_upgrade_moves_each_role_onto_the_list_and_takes_it_off(): void
    {
        $other = $this->register('other-app');
        $holder = User::factory()->create(['user_role' => 'user,admin,access-manage:example-app,access-directory:example-app,access-invite:*,access-view:gone-app,impersonate:example-app']);
        $denied = User::factory()->create(['user_role' => 'user,access-view:example-app']);
        app(ApplicationAccessLists::class)->put($this->application, 'person', 'deny',
            ApplicationAccessEntry::SOURCE_ADMINISTRATOR, subject: $denied->id, verb: 'view');
        $deleted = User::factory()->create(['user_role' => 'user,access-manage:example-app']);
        $deleted->delete();
        $bystander = User::factory()->create(['user_role' => 'user,admin']);
        $upgrade = app(DelegatedRolesUpgrade::class);
        $this->assertTrue($upgrade->pending());

        $result = $upgrade->run();

        $this->assertSame(['people' => 3, 'entries' => 4, 'dropped' => ['access-view:gone-app']], $result);
        $this->assertFalse($upgrade->pending());
        $this->assertSame(['user', 'admin', 'impersonate:example-app'], $holder->fresh()->roleNames());
        $this->assertSame(['user'], $denied->fresh()->roleNames());
        $this->assertSame(['user'], User::withTrashed()->find($deleted->id)->roleNames());
        $this->assertSame(['user', 'admin'], $bystander->fresh()->roleNames());

        $this->assertTrue($this->permissions()->canBrowseDirectory($holder, 'example-app'));
        $this->assertTrue($this->permissions()->canInvite($holder, 'example-app'));
        // Inviting with roles reached every application; administering it still needs its own grant.
        $this->assertFalse($this->permissions()->canInvite($holder, 'other-app'));
        $this->assertDatabaseHas('application_access_entries', ['registered_application_id' => $other->id, 'subject' => $holder->id, 'verb' => 'invite_roles', 'effect' => 'allow', 'source' => 'migration']);
        // An existing deny is kept.
        $this->assertFalse($this->permissions()->canView($denied, 'example-app'));
        $this->assertSame(0, ApplicationAccessEntry::query()->where('subject', $deleted->id)->count());

        $audit = AuthAuditLog::query()->where('event', DelegatedRolesUpgrade::EVENT_MOVED)->where('user_id', $holder->id)->sole();
        $this->assertSame(['access-view:gone-app'], $audit->metadata['unregistered_roles']);
        $this->assertCount(4, $audit->metadata['entries']);
        $this->assertSame(3, AuthAuditLog::query()->where('event', DelegatedRolesUpgrade::EVENT_MOVED)->count());

        $this->assertSame(['people' => 0, 'entries' => 0, 'dropped' => []], $upgrade->run());
    }

    public function test_the_migration_moves_the_roles(): void
    {
        $holder = User::factory()->create(['user_role' => 'user,access-view:example-app']);
        $migration = require dirname(__DIR__, 2).'/database/migrations/2026_12_18_000000_move_delegated_roles_onto_access_lists.php';

        $migration->up();
        $migration->up();

        $this->assertSame(['user'], $holder->fresh()->roleNames());
        $this->assertTrue($this->permissions()->canView($holder, 'example-app'));
        $this->assertSame(1, AuthAuditLog::query()->where('event', DelegatedRolesUpgrade::EVENT_MOVED)->count());
    }

    public function test_the_upgrade_command_reports_moved_roles(): void
    {
        User::factory()->create(['user_role' => 'user,access-manage:example-app']);

        $this->artisan('auth-manager:access-lists', ['action' => 'upgrade'])
            ->expectsOutputToContain('People whose delegated-administration roles moved onto lists')->assertSuccessful();
        $this->artisan('auth-manager:access-lists', ['action' => 'upgrade'])
            ->expectsOutputToContain('no group links or delegated-administration roles are left')->assertSuccessful();
    }

    private function permissions(): DelegatedAccessPermissions
    {
        return app(DelegatedAccessPermissions::class);
    }

    private function register(string $key): RegisteredApplication
    {
        return RegisteredApplication::query()->create(['key' => $key, 'name' => ucfirst(str_replace('-', ' ', $key)),
            'launch_url' => "https://{$key}.example.test", 'enabled' => true, 'access_list_enabled_at' => now()]);
    }

    private function url(string $suffix = '/entries'): string
    {
        return "/api/admin/applications/example-app/access{$suffix}";
    }

    /** @param array<string, mixed> $entry */
    private function entry(array $entry): TestResponse
    {
        return $this->asAdmin()->putJson($this->url(), $entry)->assertOk();
    }

    private function asAdmin(): self
    {
        return $this->actingAs($this->admin);
    }

    /** @param list<User> $members */
    private function group(string $name, array $members = []): int
    {
        $id = (int) $this->asAdmin()->postJson('/api/admin/groups', ['name' => $name, 'description' => null])->assertCreated()->json('group.id');
        foreach ($members as $member) {
            $this->asAdmin()->putJson("/api/admin/groups/{$id}/members/{$member->id}")->assertOk();
        }

        return $id;
    }
}
