<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\AccessListAdministration;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\TestCase;

/** Application access lists decide sign-in and are materialized into ordinary grants. */
class ApplicationAccessListTest extends TestCase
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
        DB::purge('list-copy-target');
        parent::tearDown();
    }

    public function test_only_an_active_provider_administrator_reads_or_changes_a_list(): void
    {
        [$application] = $this->application();
        $person = User::factory()->create(['user_role' => 'user']);

        $this->getJson("/api/admin/applications/{$application->key}/access")->assertUnauthorized();
        $this->actingAs($person)->getJson("/api/admin/applications/{$application->key}/access")->assertForbidden();
        $this->actingAs($person)->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'all_users', 'effect' => 'allow'])->assertForbidden();
        $this->assertSame(0, ApplicationAccessEntry::query()->count());
    }

    public function test_an_import_preview_writes_nothing_and_apply_moves_grants_and_group_links_onto_the_list(): void
    {
        [$application, $clientId] = $this->application();
        $direct = User::factory()->create(['user_role' => 'user']);
        $member = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $direct->id, $clientId);
        $group = $this->group('Staff', clients: [$clientId], members: [$member]);

        $this->artisan('auth-manager:access-lists', ['action' => 'import', 'application' => $application->key])->assertSuccessful()->run();
        $this->assertSame(0, ApplicationAccessEntry::query()->count());
        $this->assertDatabaseHas('access_group_clients', ['access_group_id' => $group, 'oauth_client_id' => $clientId]);
        $this->assertFalse($application->fresh()->hasActiveAccessList());

        $result = app(AccessListAdministration::class)->activate($application, apply: true);

        $this->assertSame([], $result['granted']);
        $this->assertSame([], $result['revoked']);
        $this->assertSame(1, $result['group_links']);
        $this->assertTrue($application->fresh()->hasActiveAccessList());
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'person:'.$direct->id, 'effect' => 'allow', 'source' => 'migration']);
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'group:'.$group, 'effect' => 'allow', 'source' => 'migration']);
        $this->assertDatabaseMissing('access_group_clients', ['access_group_id' => $group]);
        $this->assertTrue($this->allows($direct, $clientId));
        $this->assertTrue($this->allows($member, $clientId));
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $direct->id, 'oauth_client_id' => $clientId, 'direct' => true]);
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $member->id, 'oauth_client_id' => $clientId, 'direct' => false]);
        $this->artisan('auth-manager:access-lists', ['action' => 'diff', 'application' => $application->key])->assertSuccessful()->run();
        $this->assertDatabaseHas('auth_audit_log', ['event' => AccessListAdministration::EVENT_ACTIVATED]);
    }

    public function test_an_import_previews_the_clients_a_person_gains_when_an_entry_covers_the_whole_application(): void
    {
        [$application, $web, $mobile] = $this->application(clients: 2);
        $person = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $person->id, $web);

        $preview = app(AccessListAdministration::class)->activate($application, apply: false);

        $this->assertSame([['subject' => (string) $person->id, 'oauth_client_id' => $mobile]], $preview['granted']);
        $this->assertFalse($this->allows($person, $mobile), 'A preview grants nothing.');

        app(AccessListAdministration::class)->activate($application, apply: true);
        $this->assertTrue($this->allows($person, $mobile));
    }

    public function test_all_users_grants_every_account_including_new_ones_and_removing_it_revokes_their_tokens(): void
    {
        [$application, $clientId] = $this->activeApplication();
        $existing = User::factory()->create(['user_role' => 'user']);

        $this->asAdmin()->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'all_users', 'effect' => 'allow'])
            ->assertOk()
            ->assertJsonPath('entries.0.principal', 'all_users');

        $this->assertTrue($this->allows($existing, $clientId));
        $this->assertTrue($this->allows($this->admin, $clientId));
        $created = (int) $this->asAdmin()->postJson('/api/admin/users', [
            'name' => 'New Person', 'email' => 'new.person@example.test', 'password' => 'correct horse battery staple', 'password_confirmation' => 'correct horse battery staple',
            'enabled' => true, 'client_ids' => [],
        ])->assertCreated()->json('user.id');
        $this->assertTrue($this->allows(User::query()->findOrFail($created), $clientId), 'A new account is one of All users.');
        $token = $this->accessToken($existing, $clientId);

        $entry = ApplicationAccessEntry::query()->where('principal', 'all_users')->firstOrFail();
        $this->asAdmin()->deleteJson("/api/admin/applications/{$application->key}/access/entries/{$entry->id}")->assertOk();

        $this->assertFalse($this->allows($existing, $clientId));
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => true]);
        $this->assertDatabaseHas('auth_audit_log', ['event' => AccessListAdministration::EVENT_ENTRY_REMOVED, 'acting_user_id' => $this->admin->id]);
    }

    public function test_all_users_cannot_be_denied(): void
    {
        [$application] = $this->activeApplication();

        $this->asAdmin()->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'all_users', 'effect' => 'deny'])
            ->assertUnprocessable();
        $this->assertSame(0, ApplicationAccessEntry::query()->count());
    }

    public function test_a_person_deny_beats_all_users_and_their_groups_and_revokes_their_tokens(): void
    {
        [$application, $clientId] = $this->activeApplication();
        $person = User::factory()->create(['user_role' => 'user']);
        $group = $this->group('Staff', members: [$person]);
        $this->entry($application, ['principal' => 'all_users', 'effect' => 'allow']);
        $this->entry($application, ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow']);
        $token = $this->accessToken($person, $clientId);

        $this->entry($application, ['principal' => 'person', 'subject' => $person->id, 'effect' => 'deny'])
            ->assertJsonPath('changed.revoked.0.subject', (string) $person->id);

        $this->assertFalse($this->allows($person, $clientId));
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => true]);
        $this->asAdmin()->getJson("/api/admin/applications/{$application->key}/access/effective/{$person->id}")
            ->assertOk()
            ->assertJsonPath('allowed', false)
            ->assertJsonPath('deciding.0.principal', 'person')
            ->assertJsonPath('deciding.0.effect', 'deny')
            ->assertJsonCount(3, 'matching');
    }

    public function test_a_group_deny_beats_a_person_allow(): void
    {
        [$application, $clientId] = $this->activeApplication();
        $person = User::factory()->create(['user_role' => 'user']);
        $group = $this->group('Suspended', members: [$person]);
        $this->entry($application, ['principal' => 'person', 'subject' => $person->id, 'effect' => 'allow']);
        $this->assertTrue($this->allows($person, $clientId));

        $this->entry($application, ['principal' => 'group', 'group_id' => $group, 'effect' => 'deny']);
        $this->assertFalse($this->allows($person, $clientId));

        $this->asAdmin()->deleteJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk();
        $this->assertTrue($this->allows($person, $clientId), 'Leaving the denied group restores what the person entry allows.');
    }

    public function test_an_invitation_never_undoes_a_deny_but_an_administrator_grant_does(): void
    {
        [$application, $clientId] = $this->activeApplication();
        $person = User::factory()->create(['user_role' => 'user']);
        $this->entry($application, ['principal' => 'person', 'subject' => $person->id, 'effect' => 'deny']);

        $this->assertFalse(app(OAuthClientGrantService::class)->grant((string) $person->id, $clientId, ApplicationAccessEntry::SOURCE_INVITATION));
        $this->assertFalse($this->allows($person, $clientId));

        $this->asAdmin()->putJson("/api/admin/users/{$person->id}/clients/{$clientId}")->assertOk();
        $this->assertTrue($this->allows($person, $clientId));
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'person:'.$person->id, 'effect' => 'allow', 'source' => 'administrator', 'created_by' => $this->admin->id]);
    }

    public function test_a_direct_grant_and_revocation_on_a_governed_client_are_person_entries_covering_every_client(): void
    {
        [$application, $web, $mobile] = $this->activeApplication(clients: 2);
        $person = User::factory()->create(['user_role' => 'user']);

        $this->asAdmin()->putJson("/api/admin/users/{$person->id}/clients/{$web}")->assertOk();
        $this->assertTrue($this->allows($person, $mobile));
        $token = $this->accessToken($person, $mobile);

        $this->asAdmin()->deleteJson("/api/admin/users/{$person->id}/clients/{$web}")->assertOk();
        $this->assertFalse($this->allows($person, $web));
        $this->assertFalse($this->allows($person, $mobile));
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => true]);
        $this->assertDatabaseMissing('application_access_entries', ['principal_key' => 'person:'.$person->id]);
    }

    public function test_linking_a_governed_application_to_a_group_writes_a_group_entry_and_membership_follows_it(): void
    {
        [$application, $clientId] = $this->activeApplication();
        $person = User::factory()->create(['user_role' => 'user']);
        $group = $this->group('Staff', clients: [$clientId]);

        $this->assertDatabaseMissing('access_group_clients', ['access_group_id' => $group]);
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'group:'.$group, 'effect' => 'allow']);

        $this->asAdmin()->putJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk();
        $this->assertTrue($this->allows($person, $clientId));
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $person->id, 'oauth_client_id' => $clientId, 'direct' => false]);

        $this->asAdmin()->deleteJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk();
        $this->assertFalse($this->allows($person, $clientId));

        $this->asAdmin()->putJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk();
        $this->asAdmin()->deleteJson("/api/admin/groups/{$group}/clients/{$clientId}")->assertOk();
        $this->assertFalse($this->allows($person, $clientId));
        $this->assertDatabaseMissing('application_access_entries', ['principal_key' => 'group:'.$group]);
    }

    public function test_deleting_a_group_removes_its_entries_and_what_only_they_allowed(): void
    {
        [$application, $clientId] = $this->activeApplication();
        $person = User::factory()->create(['user_role' => 'user']);
        $group = $this->group('Staff', members: [$person]);
        $this->entry($application, ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow']);
        $this->assertTrue($this->allows($person, $clientId));

        $this->asAdmin()->deleteJson("/api/admin/groups/{$group}")->assertNoContent();

        $this->assertFalse($this->allows($person, $clientId));
        $this->assertSame(0, ApplicationAccessEntry::query()->count());
    }

    public function test_a_test_login_is_matched_only_by_an_entry_for_that_person(): void
    {
        [$application, $clientId] = $this->activeApplication();
        $this->entry($application, ['principal' => 'all_users', 'effect' => 'allow']);
        $tester = User::factory()->create(['user_role' => 'user', 'is_test_login' => true]);
        app(\BWH\AuthManager\Services\AccessLists\ApplicationAccessLists::class)->reconcilePerson((string) $tester->id, $application);

        $this->assertDatabaseMissing('oauth_client_grants', ['subject' => $tester->id]);

        app(OAuthClientGrantService::class)->grant((string) $tester->id, $clientId, ApplicationAccessEntry::SOURCE_TEST_LOGIN);
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $tester->id, 'oauth_client_id' => $clientId]);
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'person:'.$tester->id, 'source' => 'test_login']);
    }

    public function test_an_entry_needs_an_active_list(): void
    {
        [$application] = $this->application();

        $this->asAdmin()->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'all_users', 'effect' => 'allow'])
            ->assertUnprocessable();
    }

    public function test_deactivating_returns_entries_to_grants_and_group_links_without_changing_access(): void
    {
        [$application, $clientId] = $this->activeApplication();
        $direct = User::factory()->create(['user_role' => 'user']);
        $member = User::factory()->create(['user_role' => 'user']);
        $group = $this->group('Staff', members: [$member]);
        $this->entry($application, ['principal' => 'person', 'subject' => $direct->id, 'effect' => 'allow']);
        $this->entry($application, ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow']);
        $this->entry($application, ['principal' => 'all_users', 'effect' => 'allow']);

        $this->artisan('auth-manager:access-lists', ['action' => 'deactivate', 'application' => $application->key])->assertFailed()->run();

        $entry = ApplicationAccessEntry::query()->where('principal', 'all_users')->firstOrFail();
        $this->asAdmin()->deleteJson("/api/admin/applications/{$application->key}/access/entries/{$entry->id}")->assertOk();
        $this->artisan('auth-manager:access-lists', ['action' => 'deactivate', 'application' => $application->key])->assertSuccessful()->run();

        $this->assertFalse($application->fresh()->hasActiveAccessList());
        $this->assertSame(0, ApplicationAccessEntry::query()->count());
        $this->assertDatabaseHas('access_group_clients', ['access_group_id' => $group, 'oauth_client_id' => $clientId]);
        $this->assertTrue($this->allows($direct, $clientId));
        $this->assertTrue($this->allows($member, $clientId));

        $this->asAdmin()->deleteJson("/api/admin/groups/{$group}/members/{$member->id}")->assertOk();
        $this->assertFalse($this->allows($member, $clientId), 'Group links govern again.');
    }

    public function test_diff_reports_and_repairs_a_grant_written_around_the_list(): void
    {
        [$application, $clientId] = $this->activeApplication();
        $stray = User::factory()->create(['user_role' => 'user']);
        DB::table('oauth_client_grants')->insert(['subject' => $stray->id, 'oauth_client_id' => $clientId, 'direct' => true, 'created_at' => now(), 'updated_at' => now()]);

        $this->artisan('auth-manager:access-lists', ['action' => 'diff', 'application' => $application->key])->assertFailed()->run();
        $this->assertTrue($this->allows($stray, $clientId), 'A diff without --apply writes nothing.');

        $this->artisan('auth-manager:access-lists', ['action' => 'diff', 'application' => $application->key, '--apply' => true])->assertSuccessful()->run();
        $this->assertFalse($this->allows($stray, $clientId));
    }

    public function test_an_application_without_a_list_keeps_grants_and_groups(): void
    {
        [, $clientId] = $this->application();
        $person = User::factory()->create(['user_role' => 'user']);
        $group = $this->group('Staff', clients: [$clientId], members: [$person]);

        $this->assertDatabaseHas('access_group_clients', ['access_group_id' => $group, 'oauth_client_id' => $clientId]);
        $this->assertTrue($this->allows($person, $clientId));
        $this->assertSame(0, ApplicationAccessEntry::query()->count());
    }

    public function test_administrators_follows_the_provider_admin_role_as_it_changes(): void
    {
        [$application, $clientId] = $this->activeApplication();
        $person = User::factory()->create(['user_role' => 'user']);
        $this->entry($application, ['principal' => 'administrators', 'effect' => 'allow'])
            ->assertJsonPath('entries.0.label', 'Administrators');

        $this->assertTrue($this->allows($this->admin, $clientId));
        $this->assertFalse($this->allows($person, $clientId));

        $this->artisan('auth-manager:user-roles', ['user' => (string) $person->id, '--add' => ['admin']])->assertSuccessful()->run();
        $this->assertTrue($this->allows($person, $clientId), 'Becoming an administrator joins Administrators.');

        $this->artisan('auth-manager:user-roles', ['user' => (string) $person->id, '--remove' => ['admin']])->assertSuccessful()->run();
        $this->assertFalse($this->allows($person, $clientId), 'Leaving administration leaves Administrators.');
    }

    public function test_denying_administrators_keeps_them_out_whatever_else_allows_them(): void
    {
        [$application, $clientId] = $this->activeApplication();
        $person = User::factory()->create(['user_role' => 'user']);
        $this->entry($application, ['principal' => 'all_users', 'effect' => 'allow']);
        $this->entry($application, ['principal' => 'person', 'subject' => $this->admin->id, 'effect' => 'allow']);

        $this->entry($application, ['principal' => 'administrators', 'effect' => 'deny']);

        $this->assertFalse($this->allows($this->admin, $clientId));
        $this->assertTrue($this->allows($person, $clientId));
        $this->asAdmin()->getJson("/api/admin/applications/{$application->key}/access/effective/{$this->admin->id}")
            ->assertJsonPath('allowed', false)
            ->assertJsonPath('deciding.0.principal', 'administrators');
    }

    public function test_everyone_allows_every_account_and_cannot_be_denied(): void
    {
        [$application, $clientId] = $this->activeApplication();
        $person = User::factory()->create(['user_role' => 'user']);

        $this->asAdmin()->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'everyone', 'effect' => 'deny'])
            ->assertUnprocessable();
        $this->entry($application, ['principal' => 'everyone', 'effect' => 'allow'])
            ->assertJsonPath('entries.0.label', 'Everyone');

        $this->assertTrue($this->allows($person, $clientId));
        $this->assertTrue(app(\BWH\AuthManager\Services\AccessLists\ApplicationAccessLists::class)->allowsSignUp($application->fresh()));
    }

    public function test_importing_an_application_with_sign_up_needs_an_explicit_choice(): void
    {
        [$application, $clientId] = $this->application();
        config(['auth-manager.application_registration.applications' => [$application->key]]);
        $person = User::factory()->create(['user_role' => 'user']);

        $this->artisan('auth-manager:access-lists', ['action' => 'import', 'application' => $application->key, '--apply' => true])->assertFailed()->run();
        $this->assertFalse($application->fresh()->hasActiveAccessList());

        $this->artisan('auth-manager:access-lists', ['action' => 'import', 'application' => $application->key, '--apply' => true, '--everyone' => true])->assertSuccessful()->run();
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'everyone', 'effect' => 'allow', 'source' => 'migration']);
        $this->assertTrue($this->allows($person, $clientId), 'Everyone also allows every existing account.');
    }

    public function test_closing_sign_up_on_import_leaves_existing_access_alone(): void
    {
        [$application, $clientId] = $this->application();
        config(['auth-manager.application_registration.applications' => [$application->key]]);
        $person = User::factory()->create(['user_role' => 'user']);

        $this->artisan('auth-manager:access-lists', ['action' => 'import', 'application' => $application->key, '--apply' => true, '--close-sign-up' => true])->assertSuccessful()->run();

        $this->assertTrue($application->fresh()->hasActiveAccessList());
        $this->assertFalse(app(\BWH\AuthManager\Services\AccessLists\ApplicationAccessLists::class)->allowsSignUp($application->fresh()));
        $this->assertFalse($this->allows($person, $clientId));
    }

    public function test_a_directory_copy_carries_access_lists_and_which_applications_they_govern(): void
    {
        [$application, $clientId] = $this->activeApplication();
        $member = User::factory()->create(['user_role' => 'user']);
        $denied = User::factory()->create(['user_role' => 'user']);
        $group = $this->group('Staff', members: [$member, $denied]);
        $this->entry($application, ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow']);
        $this->entry($application, ['principal' => 'person', 'subject' => $denied->id, 'effect' => 'deny']);

        $archive = $this->copyToFreshTarget();

        $this->assertNotNull(DB::table('registered_applications')->where('key', $application->key)->value('access_list_enabled_at'));
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'group:'.$group, 'effect' => 'allow'], 'list-copy-target');
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'person:'.$denied->id, 'effect' => 'deny'], 'list-copy-target');
        $this->assertTrue($this->allows($member, $clientId));
        $this->assertFalse($this->allows($denied, $clientId));
        $this->assertArrayHasKey('application_access_entries', $archive['payload']['sequence_floors']);
        $this->artisan('auth-manager:access-lists', ['action' => 'diff', 'application' => $application->key])->assertSuccessful()->run();
    }

    public function test_a_version_4_archive_imports_with_no_application_governed_by_a_list(): void
    {
        [$application, $clientId] = $this->application();
        $person = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $person->id, $clientId);
        $snapshot = app(DirectoryTransfer::class)->snapshot();
        unset($snapshot['tables']['application_access_entries'], $snapshot['sequence_floors']['application_access_entries']);
        $snapshot['tables']['registered_applications'] = array_map(static function (array $row): array {
            unset($row['access_list_enabled_at']);

            return $row;
        }, $snapshot['tables']['registered_applications']);
        $bytes = json_encode($snapshot, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $version4 = json_encode(['format' => DirectoryArchive::FORMAT, 'version' => 4, 'sha256' => hash('sha256', $bytes), 'payload' => base64_encode($bytes)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

        $archive = DirectoryArchive::decode($version4);
        $this->migrateTarget();
        app(DirectoryTransfer::class)->import($archive['checksum'], $archive['payload'], true);

        $this->assertNull(DB::table('registered_applications')->where('key', $application->key)->value('access_list_enabled_at'));
        $this->assertSame(0, DB::table('application_access_entries')->count());
        $this->assertTrue($this->allows($person, $clientId));
    }

    public function test_a_copied_entry_that_does_not_match_its_principal_is_refused(): void
    {
        [$application] = $this->activeApplication();
        $person = User::factory()->create(['user_role' => 'user']);
        $this->entry($application, ['principal' => 'person', 'subject' => $person->id, 'effect' => 'allow']);
        $snapshot = app(DirectoryTransfer::class)->snapshot();
        $entry = DirectoryArchive::unpackRow($snapshot['tables']['application_access_entries'][0]);
        $entry['principal_key'] = 'all';
        $snapshot['tables']['application_access_entries'][0] = DirectoryArchive::packRow($entry);

        $this->expectExceptionMessage('invalid application access entry');
        app(DirectoryTransfer::class)->import('synthetic', $snapshot, false);
    }

    /** @return array{checksum: string, payload: array<string, mixed>} */
    private function copyToFreshTarget(): array
    {
        config(['app.url' => 'https://id.example.test', 'bherila-auth.passkeys.rp_id' => 'example.test']);
        $archive = DirectoryArchive::decode(DirectoryArchive::encode(app(DirectoryTransfer::class)->snapshot()));
        $this->migrateTarget();
        app(DirectoryTransfer::class)->import($archive['checksum'], $archive['payload'], true);

        return $archive;
    }

    private function migrateTarget(): void
    {
        config(['database.connections.list-copy-target' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '', 'foreign_key_constraints' => true]]);
        DB::setDefaultConnection('list-copy-target');
        config(['passport.connection' => 'list-copy-target']);
        $this->artisan('migrate', ['--database' => 'list-copy-target', '--force' => true])->assertSuccessful()->run();
    }

    /** @return array{0: RegisteredApplication, 1: string, 2?: string} */
    private function activeApplication(int $clients = 1): array
    {
        $created = $this->application($clients);
        app(AccessListAdministration::class)->activate($created[0], apply: true);
        $created[0] = $created[0]->fresh();

        return $created;
    }

    /** @return array{0: RegisteredApplication, 1: string, 2?: string} */
    private function application(int $clients = 1): array
    {
        $application = RegisteredApplication::query()->create([
            'key' => 'example-'.Str::lower(Str::random(6)),
            'name' => 'Example Application',
            'launch_url' => 'https://app.example.test',
            'enabled' => true,
        ]);
        $ids = [];
        for ($i = 0; $i < $clients; $i++) {
            $ids[] = $this->client();
        }
        sort($ids);
        foreach ($ids as $id) {
            DB::table('registered_application_clients')->insert(['registered_application_id' => $application->id, 'oauth_client_id' => $id]);
        }

        return [$application, ...$ids];
    }

    /** @param array<string, mixed> $entry */
    private function entry(RegisteredApplication $application, array $entry): \Illuminate\Testing\TestResponse
    {
        return $this->asAdmin()->putJson("/api/admin/applications/{$application->key}/access/entries", $entry)->assertOk();
    }

    private function asAdmin(): self
    {
        return $this->actingAs($this->admin);
    }

    /**
     * @param  list<string>  $clients
     * @param  list<User>  $members
     */
    private function group(string $name, array $clients = [], array $members = []): int
    {
        $id = (int) $this->asAdmin()->postJson('/api/admin/groups', ['name' => $name, 'description' => null])
            ->assertCreated()
            ->json('group.id');
        foreach ($clients as $clientId) {
            $this->asAdmin()->putJson("/api/admin/groups/{$id}/clients/{$clientId}")->assertOk();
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

    private function client(): string
    {
        $id = (string) Str::uuid();
        DB::table('oauth_clients')->insert([
            'id' => $id,
            'name' => 'Example Application',
            'secret' => null,
            'redirect_uris' => json_encode(['https://app.example.test/oauth/callback']),
            'grant_types' => json_encode(['authorization_code', 'refresh_token']),
            'revoked' => false,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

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
