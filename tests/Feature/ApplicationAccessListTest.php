<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\AccessListAdministration;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\AccessLists\LegacyAccessUpgrade;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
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

    public function test_cleanup_removes_only_redundant_sign_in_allows_and_preserves_tokens_and_history(): void
    {
        [$app, $first, $second] = $this->application(2);
        [$other, $third] = $this->application();
        $person = User::factory()->create(['user_role' => 'user']);
        $denied = User::factory()->create(['user_role' => 'user']);
        $tester = User::factory()->create(['user_role' => 'user', 'is_test_login' => true, 'email' => 'tester@example.test', 'test_login_expires_at' => now()->addHour()]);
        $allow = ['principal' => 'person', 'subject' => $person->id, 'effect' => 'allow'];
        $this->entry($app, $allow);
        $this->entry($other, $allow);
        $this->entry($app, $allow + ['verb' => 'invite']);
        $this->entry($app, $allow + ['verb' => 'manage']);
        $this->entry($app, ['principal' => 'person', 'subject' => $denied->id, 'effect' => 'deny']);
        $this->entry($app, ['principal' => 'group', 'group_id' => $this->group('Team'), 'effect' => 'allow']);
        app(OAuthClientGrantService::class)->grant((string) $tester->id, $first, ApplicationAccessEntry::SOURCE_TEST_LOGIN);
        $this->entry($app, ['principal' => 'all_users', 'effect' => 'allow']);
        $token = $this->accessToken($person, $first);
        $url = "/api/admin/applications/{$app->key}/access/cleanup";
        $before = DB::table('application_admissions')->count();
        $preview = $this->asAdmin()->getJson($url)->assertOk()->assertJsonCount(1, 'people')->assertJsonPath('people.0', $person->email);
        $this->assertTrue((bool) DB::table('oauth_client_grants')->where('subject', $person->id)->where('oauth_client_id', $first)->value('direct'));
        $body = ['revision' => $preview->json('revision')];
        $this->postJson($url, [])->assertUnprocessable();
        $this->postJson($url, $body)->assertOk()->assertJsonPath('removed', 1);
        $this->postJson($url, $body)->assertConflict();
        foreach ([$first, $second, $third] as $client) {
            $this->assertDatabaseHas('oauth_client_grants', ['subject' => $person->id, 'oauth_client_id' => $client, 'direct' => $client === $third]);
        }
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => false]);
        $this->assertDatabaseCount('application_admissions', $before);
        $this->assertDatabaseHas('auth_audit_log', ['event' => AccessListAdministration::EVENT_ENTRY_REMOVED, 'acting_user_id' => $this->admin->id]);
        $this->assertFalse($this->allows($denied, $first));
        $this->assertTrue($this->allows($tester, $first));
        $this->assertSame(6, ApplicationAccessEntry::where('registered_application_id', $app->id)->count());
        $this->asAdmin()->getJson($url)->assertJsonCount(0, 'people');
    }

    public function test_cleanup_handles_multiple_batches_and_rejects_new_candidates_after_preview(): void
    {
        [$app, $client] = $this->application();
        $people = User::factory()->count(401)->create(['user_role' => 'user']);
        $this->entry($app, ['principal' => 'all_users', 'effect' => 'allow']);
        $url = "/api/admin/applications/{$app->key}/access/cleanup";
        $lists = app(ApplicationAccessLists::class);
        foreach ($people->take(400) as $user) {
            $lists->put($app, 'person', 'allow', 'migration', subject: $user->id);
        }
        $lists->reconcileApplication($app);
        $revision = $this->asAdmin()->getJson($url)->assertJsonCount(400, 'people')->json('revision');
        $this->entry($app, ['principal' => 'person', 'subject' => $people->last()->id, 'effect' => 'allow']);
        $this->postJson($url, ['revision' => $revision])->assertConflict();
        $new = $this->getJson($url)->assertJsonCount(401, 'people')->assertJsonPath('coverage', 'all_users');
        $this->postJson($url, ['revision' => $new->json('revision')])->assertOk()->assertJsonPath('removed', 401);
        $this->assertSame(402, DB::table('oauth_client_grants')->where('oauth_client_id', $client)->where('direct', false)->count());
        $this->assertDatabaseCount('application_access_entries', 1);
    }

    public function test_cleanup_rechecks_coverage_and_authority_after_preview(): void
    {
        [$app, $client] = $this->application();
        $user = User::factory()->create(['user_role' => 'user']);
        $this->entry($app, ['principal' => 'person', 'subject' => $user->id, 'effect' => 'allow']);
        $url = "/api/admin/applications/{$app->key}/access/cleanup";
        $this->asAdmin()->getJson($url)->assertJsonCount(0, 'people');
        $this->entry($app, ['principal' => 'everyone', 'effect' => 'allow']);
        $body = ['revision' => $this->getJson($url)->assertJsonCount(1, 'people')->json('revision')];
        $this->actingAs($user)->getJson($url)->assertForbidden();
        $this->postJson($url, $body)->assertForbidden();
        $id = ApplicationAccessEntry::where('principal', 'everyone')->sole()->id;
        $this->asAdmin()->deleteJson("/api/admin/applications/{$app->key}/access/entries/{$id}")->assertOk();
        $this->postJson($url, $body)->assertConflict();
        $this->assertTrue($this->allows($user, $client));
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

    public function test_the_legacy_upgrade_moves_grants_and_group_links_onto_the_list_without_changing_access(): void
    {
        [$application, $clientId] = $this->application(legacy: true);
        $direct = User::factory()->create(['user_role' => 'user']);
        $member = User::factory()->create(['user_role' => 'user']);
        $group = $this->group('Staff', members: [$member]);
        $this->legacyGrant($direct, $clientId, direct: true);
        $this->legacyGrant($member, $clientId, direct: false);
        $this->legacyLink($group, $clientId);
        $upgrade = app(LegacyAccessUpgrade::class);
        $this->assertTrue($upgrade->pending());

        $result = $upgrade->run();

        $this->assertSame([['key' => $application->key, 'entries' => 2, 'everyone' => false, 'granted' => 0, 'revoked' => 0]], $result['applications']);
        $this->assertFalse($upgrade->pending());
        $this->assertNotNull($application->fresh()->access_list_enabled_at);
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'person:'.$direct->id, 'effect' => 'allow', 'source' => 'migration']);
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'group:'.$group, 'effect' => 'allow', 'source' => 'migration']);
        $this->assertDatabaseMissing('access_group_clients', ['access_group_id' => $group]);
        $this->assertTrue($this->allows($direct, $clientId));
        $this->assertTrue($this->allows($member, $clientId));
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $direct->id, 'oauth_client_id' => $clientId, 'direct' => true]);
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $member->id, 'oauth_client_id' => $clientId, 'direct' => false]);
        $this->artisan('auth-manager:access-lists', ['action' => 'diff', 'application' => $application->key])->assertSuccessful()->run();
        $this->assertDatabaseHas('auth_audit_log', ['event' => LegacyAccessUpgrade::EVENT_ACTIVATED]);

        $this->assertSame([], $upgrade->run()['applications'], 'A second run has nothing left to move.');
    }

    public function test_the_legacy_upgrade_gives_a_person_every_client_of_an_application_they_held_one_of(): void
    {
        [, $web, $mobile] = $this->application(clients: 2, legacy: true);
        $person = User::factory()->create(['user_role' => 'user']);
        $this->legacyGrant($person, $web, direct: true);
        $this->assertFalse($this->allows($person, $mobile));

        $result = app(LegacyAccessUpgrade::class)->run();

        $this->assertSame(1, $result['applications'][0]['granted']);
        $this->assertTrue($this->allows($person, $mobile));
    }

    public function test_all_users_grants_every_account_including_new_ones_and_removing_it_revokes_their_tokens(): void
    {
        [$application, $clientId] = $this->application();
        $existing = User::factory()->create(['user_role' => 'user']);

        $this->asAdmin()->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'all_users', 'effect' => 'allow'])
            ->assertOk()
            ->assertJsonPath('entries.0.principal', 'all_users');

        $this->assertTrue($this->allows($existing, $clientId));
        $this->assertTrue($this->allows($this->admin, $clientId));
        $created = (int) $this->recentlySignedIn($this->admin)->postJson('/api/admin/users', [
            'name' => 'New Person', 'email' => 'new.person@example.test', 'password' => 'correct horse battery staple', 'password_confirmation' => 'correct horse battery staple',
            'enabled' => true, 'client_ids' => [],
        ])->assertCreated()->json('user.id');
        $this->assertTrue($this->allows(User::query()->findOrFail($created), $clientId), 'A new account is one of Authenticated Users.');
        $token = $this->accessToken($existing, $clientId);

        $entry = ApplicationAccessEntry::query()->where('principal', 'all_users')->firstOrFail();
        $this->asAdmin()->deleteJson("/api/admin/applications/{$application->key}/access/entries/{$entry->id}")->assertOk();

        $this->assertFalse($this->allows($existing, $clientId));
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => true]);
        $this->assertDatabaseHas('auth_audit_log', ['event' => AccessListAdministration::EVENT_ENTRY_REMOVED, 'acting_user_id' => $this->admin->id]);
    }

    public function test_all_users_cannot_be_denied(): void
    {
        [$application] = $this->application();

        $this->asAdmin()->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'all_users', 'effect' => 'deny'])
            ->assertUnprocessable();
        $this->assertSame(0, ApplicationAccessEntry::query()->count());
    }

    public function test_a_person_deny_beats_all_users_and_their_groups_and_revokes_their_tokens(): void
    {
        [$application, $clientId] = $this->application();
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
        [$application, $clientId] = $this->application();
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
        [$application, $clientId] = $this->application();
        $person = User::factory()->create(['user_role' => 'user']);
        $this->entry($application, ['principal' => 'person', 'subject' => $person->id, 'effect' => 'deny']);

        $this->assertFalse(app(OAuthClientGrantService::class)->grant((string) $person->id, $clientId, ApplicationAccessEntry::SOURCE_INVITATION));
        $this->assertFalse($this->allows($person, $clientId));

        $this->recentlySignedIn($this->admin)->putJson("/api/admin/users/{$person->id}/clients/{$clientId}")->assertOk();
        $this->assertTrue($this->allows($person, $clientId));
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'person:'.$person->id, 'effect' => 'allow', 'source' => 'administrator', 'created_by' => $this->admin->id]);
    }

    public function test_a_direct_grant_and_revocation_on_a_governed_client_are_person_entries_covering_every_client(): void
    {
        [$application, $web, $mobile] = $this->application(clients: 2);
        $person = User::factory()->create(['user_role' => 'user']);

        $this->recentlySignedIn($this->admin)->putJson("/api/admin/users/{$person->id}/clients/{$web}")->assertOk();
        $this->assertTrue($this->allows($person, $mobile));
        $token = $this->accessToken($person, $mobile);

        $this->asAdmin()->deleteJson("/api/admin/users/{$person->id}/clients/{$web}")->assertOk();
        $this->assertFalse($this->allows($person, $web));
        $this->assertFalse($this->allows($person, $mobile));
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => true]);
        $this->assertDatabaseMissing('application_access_entries', ['principal_key' => 'person:'.$person->id]);
    }

    public function test_a_group_entry_allows_its_members_as_membership_changes(): void
    {
        [$application, $clientId] = $this->application();
        $person = User::factory()->create(['user_role' => 'user']);
        $group = $this->group('Staff');

        $this->entry($application, ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow']);
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'group:'.$group, 'effect' => 'allow']);

        $this->asAdmin()->putJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk();
        $this->assertTrue($this->allows($person, $clientId));
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $person->id, 'oauth_client_id' => $clientId, 'direct' => false]);

        $this->asAdmin()->deleteJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk();
        $this->assertFalse($this->allows($person, $clientId));

        $this->asAdmin()->putJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk();
        $entry = ApplicationAccessEntry::query()->where('principal_key', 'group:'.$group)->firstOrFail();
        $this->asAdmin()->deleteJson("/api/admin/applications/{$application->key}/access/entries/{$entry->id}")->assertOk();
        $this->assertFalse($this->allows($person, $clientId));
        $this->assertDatabaseMissing('application_access_entries', ['principal_key' => 'group:'.$group]);
    }

    public function test_deleting_a_group_removes_its_entries_and_what_only_they_allowed(): void
    {
        [$application, $clientId] = $this->application();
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
        [$application, $clientId] = $this->application();
        $this->entry($application, ['principal' => 'all_users', 'effect' => 'allow']);
        $tester = User::factory()->create(['user_role' => 'user', 'is_test_login' => true]);
        app(ApplicationAccessLists::class)->reconcilePerson((string) $tester->id, $application);

        $this->assertDatabaseMissing('oauth_client_grants', ['subject' => $tester->id]);

        app(OAuthClientGrantService::class)->grant((string) $tester->id, $clientId, ApplicationAccessEntry::SOURCE_TEST_LOGIN);
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $tester->id, 'oauth_client_id' => $clientId]);
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'person:'.$tester->id, 'source' => 'test_login']);
    }

    public function test_diff_reports_and_repairs_a_grant_written_around_the_list(): void
    {
        [$application, $clientId] = $this->application();
        $stray = User::factory()->create(['user_role' => 'user']);
        DB::table('oauth_client_grants')->insert(['subject' => $stray->id, 'oauth_client_id' => $clientId, 'direct' => true, 'created_at' => now(), 'updated_at' => now()]);

        $this->artisan('auth-manager:access-lists', ['action' => 'diff', 'application' => $application->key])->assertFailed()->run();
        $this->assertTrue($this->allows($stray, $clientId), 'A diff without --apply writes nothing.');

        $this->artisan('auth-manager:access-lists', ['action' => 'diff', 'application' => $application->key, '--apply' => true])->assertSuccessful()->run();
        $this->assertFalse($this->allows($stray, $clientId));
    }

    public function test_a_client_outside_every_application_keeps_plain_grants_and_its_group_links_become_direct_grants(): void
    {
        $clientId = $this->client();
        $direct = User::factory()->create(['user_role' => 'user']);
        $member = User::factory()->create(['user_role' => 'user']);
        $group = $this->group('Staff', members: [$member]);
        $this->assertTrue(app(OAuthClientGrantService::class)->grant((string) $direct->id, $clientId));
        $this->legacyGrant($member, $clientId, direct: false);
        $this->legacyLink($group, $clientId);

        $result = app(LegacyAccessUpgrade::class)->run();

        $this->assertSame(['applications' => [], 'links_retired' => 1, 'grants_kept' => 1], $result);
        $this->assertDatabaseMissing('access_group_clients', ['access_group_id' => $group]);
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $direct->id, 'oauth_client_id' => $clientId, 'direct' => true]);
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $member->id, 'oauth_client_id' => $clientId, 'direct' => true]);
        $this->assertDatabaseHas('auth_audit_log', ['event' => LegacyAccessUpgrade::EVENT_LINKS_RETIRED]);
        $this->assertSame(0, ApplicationAccessEntry::query()->count());

        $this->asAdmin()->deleteJson("/api/admin/groups/{$group}/members/{$member->id}")->assertOk();
        $this->assertTrue($this->allows($member, $clientId), 'Leaving the group no longer takes away what its link gave.');
    }

    public function test_administrators_follows_the_provider_admin_role_as_it_changes(): void
    {
        [$application, $clientId] = $this->application();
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
        [$application, $clientId] = $this->application();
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
        [$application, $clientId] = $this->application();
        $person = User::factory()->create(['user_role' => 'user']);

        $this->asAdmin()->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'everyone', 'effect' => 'deny'])
            ->assertUnprocessable();
        $this->entry($application, ['principal' => 'everyone', 'effect' => 'allow'])
            ->assertJsonPath('entries.0.label', 'Everyone');

        $this->assertTrue($this->allows($person, $clientId));
        $this->assertTrue(app(ApplicationAccessLists::class)->allowsSignUp($application->fresh()));
    }

    public function test_upgrading_an_application_with_sign_up_allows_everyone(): void
    {
        [$application, $clientId] = $this->application(legacy: true);
        config(['auth-manager.application_registration.applications' => [$application->key]]);
        $person = User::factory()->create(['user_role' => 'user']);

        $this->artisan('auth-manager:access-lists', ['action' => 'upgrade'])->assertSuccessful()->run();

        $this->assertNotNull($application->fresh()->access_list_enabled_at);
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'everyone', 'effect' => 'allow', 'source' => 'migration']);
        $this->assertTrue(app(ApplicationAccessLists::class)->allowsSignUp($application->fresh()));
        $this->assertTrue($this->allows($person, $clientId), 'Everyone also allows every existing account.');
        $this->artisan('auth-manager:access-lists', ['action' => 'upgrade'])->assertSuccessful()->expectsOutputToContain('Every registered application has its access list')->run();
    }

    public function test_a_directory_copy_carries_access_lists_and_which_applications_they_govern(): void
    {
        [$application, $clientId] = $this->application();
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

    /** @return array<string, array{string}> */
    public static function legacyConversionFailures(): array
    {
        return [
            'access list activation' => ['access_list_enabled_at ON registered_applications'],
            'delegated role conversion' => ['user_role ON users'],
        ];
    }

    #[DataProvider('legacyConversionFailures')]
    public function test_failed_legacy_conversion_leaves_a_fresh_target_and_retry_saves_the_final_report(string $update): void
    {
        [$application, $clientId] = $this->application(legacy: true);
        $person = User::factory()->create(['user_role' => 'user,access-view:'.$application->key]);
        $this->legacyGrant($person, $clientId, direct: true);
        $archive = DirectoryArchive::decode(DirectoryArchive::encode(app(DirectoryTransfer::class)->snapshot()));
        $this->migrateTarget();
        $transfer = app(DirectoryTransfer::class);

        // Fail after entries have been inserted, on the isolated SQLite target.
        DB::unprepared("CREATE TRIGGER fail_conversion BEFORE UPDATE OF {$update} BEGIN SELECT RAISE(ABORT, 'conversion interrupted'); END");
        try {
            $transfer->import($archive['checksum'], $archive['payload'], true);
            $this->fail('Expected the conversion to be interrupted.');
        } catch (QueryException $exception) {
            $this->assertStringContainsString('conversion interrupted', $exception->getMessage());
        }
        foreach (['directory_imports', 'users', 'registered_applications', 'application_access_entries'] as $table) {
            $this->assertDatabaseCount($table, 0, 'list-copy-target');
        }

        DB::unprepared('DROP TRIGGER fail_conversion');
        $report = $transfer->import($archive['checksum'], $archive['payload'], true);
        $this->assertSame(1, $report['access_lists_created']);
        $this->assertSame(1, $report['delegated_roles_moved']);
        $this->assertSame(array_replace($report, ['already_imported' => 1]), $transfer->import($archive['checksum'], $archive['payload'], true));
    }

    public function test_a_version_4_archive_is_moved_onto_access_lists_on_import(): void
    {
        [$application, $clientId] = $this->application(legacy: true);
        $person = User::factory()->create(['user_role' => 'user']);
        $this->legacyGrant($person, $clientId, direct: true);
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
        $report = app(DirectoryTransfer::class)->import($archive['checksum'], $archive['payload'], true);

        $this->assertSame(1, $report['access_lists_created']);
        $this->assertNotNull(DB::table('registered_applications')->where('key', $application->key)->value('access_list_enabled_at'));
        $this->assertDatabaseHas('application_access_entries', ['principal_key' => 'person:'.$person->id, 'effect' => 'allow', 'source' => 'migration'], 'list-copy-target');
        $this->assertTrue($this->allows($person, $clientId));
    }

    public function test_a_copied_entry_that_does_not_match_its_principal_is_refused(): void
    {
        [$application] = $this->application();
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

    private function signInManager(RegisteredApplication $app): User
    {
        $this->withoutVite();
        $manager = User::factory()->create(['user_role' => 'user']);
        foreach (['access', 'manage_sign_in'] as $verb) {
            $this->entry($app, ['principal' => 'person', 'subject' => $manager->id, 'effect' => 'allow', 'verb' => $verb]);
        }

        return $manager;
    }

    public function test_sign_in_manager_directory_requires_both_verbs_and_respects_nested_groups_and_denies(): void
    {
        $this->withoutVite();
        config(['delegated-access.enabled' => false]);
        [$app] = $this->application();
        [$other] = $this->application();
        $person = User::factory()->create(['user_role' => 'user']);
        $parent = $this->group('Hosts');
        $child = $this->group('Team', [$person]);
        $this->asAdmin()->putJson("/api/admin/groups/$parent/groups/$child")->assertOk();
        $allow = ['principal' => 'group', 'group_id' => $parent, 'effect' => 'allow'];
        $this->entry($app, $allow + ['verb' => 'manage_sign_in']);
        $this->entry($other, $allow + ['verb' => 'manage']);
        $this->entry($other, $allow);
        $this->actingAs($person)->get('/applications/manage')->assertNotFound();
        $this->entry($app, $allow);
        $this->actingAs($person)->get('/applications/manage')->assertOk()
            ->assertSee("/applications/$app->key/access/sign-in")->assertDontSee("/applications/$other->key/access/sign-in");
        $this->entry($app, ['principal' => 'person', 'subject' => $person->id, 'effect' => 'deny']);
        $this->actingAs($person)->get('/applications/manage')->assertNotFound();
        $this->get("/applications/$app->key/access/sign-in")->assertNotFound();
    }

    public function test_sign_in_manager_reviews_expire_and_cannot_substitute_another_person(): void
    {
        [$app,$client] = $this->application();
        $actor = $this->signInManager($app);
        $guest = User::factory()->create();
        $other = User::factory()->unverified()->create();
        $url = "/applications/$app->key/access/sign-in";
        $this->recentlySignedIn($actor)->post("$url/preview", ['email' => $other->email])->assertSessionHasErrors('access');
        $preview = $this->post("$url/preview", ['email' => $guest->email])->assertOk();
        $this->post("$url/apply", ['confirmation' => $preview->viewData('token'), 'email' => $other->email])->assertConflict();
        $preview = $this->post("$url/preview", ['email' => $guest->email])->assertOk();
        $this->travel(6)->minutes();
        $this->recentlySignedIn($actor)->post("$url/apply", ['confirmation' => $preview->viewData('token')])->assertConflict();
        $this->assertFalse($this->allows($other, $client));
        $this->assertFalse($this->allows($guest, $client));
    }

    public function test_sign_in_managers_share_a_list_and_only_the_last_grant_removal_revokes_tokens(): void
    {
        config(['delegated-access.enabled' => false, 'application-registry.launch_enabled' => false]);
        [$app,$client] = $this->application();
        [$other,$elsewhere] = $this->application();
        $manager = $this->signInManager($app);
        $second = $this->signInManager($app);
        $guest = User::factory()->create();
        $this->entry($other, ['principal' => 'person', 'subject' => $guest->id, 'effect' => 'allow']);
        $group = $this->group('Family', [$guest]);
        $this->entry($app, ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow', 'verb' => 'offer_group']);
        $url = "/applications/{$app->key}/access/sign-in";
        $this->recentlySignedIn($manager)->get('/applications/manage')->assertOk()->assertSee($url)->assertDontSee($other->key);
        $this->get($url)->assertOk()->assertSee('Family')->assertDontSee($guest->email)->assertDontSee($second->email);
        $preview = $this->post("$url/preview", ['email' => strtoupper($guest->email)])->assertOk()->assertSee($guest->email);
        $this->assertFalse($this->allows($guest, $client));
        $confirm = ['confirmation' => $preview->viewData('token')];
        $this->post("$url/apply", $confirm)->assertRedirect($url);
        $this->post("$url/apply", $confirm)->assertConflict();
        $this->assertTrue($this->allows($guest, $client));
        $this->assertDatabaseHas('auth_audit_log', ['event' => AccessListAdministration::EVENT_ENTRY_SET, 'acting_user_id' => $manager->id, 'auth_method' => 'sign_in_manager']);
        $this->assertDatabaseHas('application_admissions', ['registered_application_id' => $app->id, 'subject' => $guest->id, 'source' => 'sign_in_manager']);
        $token = $this->accessToken($guest, $client);
        $unrelated = $this->accessToken($guest, $elsewhere);

        $preview = $this->post("$url/preview", ['group_id' => $group])->assertOk()->assertSee('Already allowed: 1');
        $this->post("$url/apply", ['confirmation' => $preview->viewData('token')])->assertRedirect($url);
        $this->recentlySignedIn($second)->get($url)->assertOk()->assertSee($guest->email);
        $direct = $app->accessEntries()->where('subject', $guest->id)->sole();
        $preview = $this->post("$url/preview", ['entry_id' => $direct->id])->assertOk()->assertSee('Still has access through Family.');
        $this->post("$url/apply", ['confirmation' => $preview->viewData('token')])->assertRedirect($url);
        $this->get($url)->assertSee('Still has access through Family.');
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => false]);
        $this->assertDatabaseHas('auth_audit_log', ['event' => AccessListAdministration::EVENT_ENTRY_REMOVED, 'acting_user_id' => $second->id, 'auth_method' => 'sign_in_manager']);
        $groupGrant = $app->accessEntries()->where('access_group_id', $group)->where('verb', 'access')->sole();
        $preview = $this->post("$url/preview", ['entry_id' => $groupGrant->id])->assertOk()->assertSee('Losing access: 1');
        $this->post("$url/apply", ['confirmation' => $preview->viewData('token')])->assertRedirect($url);
        $this->assertFalse($this->allows($guest, $client));
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $token, 'revoked' => true]);
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $unrelated, 'revoked' => false]);
        $this->assertDatabaseHas('access_group_members', ['subject' => $guest->id, 'access_group_id' => $group]);
    }

    public function test_sign_in_managers_cannot_change_blocks_roles_other_apps_or_protected_people_even_indirectly(): void
    {
        [$app] = $this->application();
        [$other] = $this->application();
        $actor = $this->signInManager($app);
        $peer = $this->signInManager($app);
        $guest = User::factory()->create();
        $this->entry($other, ['principal' => 'person', 'subject' => $guest->id, 'effect' => 'allow']);
        $this->entry($app, ['principal' => 'person', 'subject' => $guest->id, 'effect' => 'deny']);
        $this->entry($app, ['principal' => 'administrators', 'effect' => 'allow']);
        $group = $this->group('Family');
        $child = $this->group('Private', [$this->admin]);
        $this->asAdmin()->putJson("/api/admin/groups/$group/groups/$child")->assertOk();
        $this->entry($app, ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow', 'verb' => 'offer_group']);
        $this->entry($app, ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow']);
        $url = "/applications/{$app->key}/access/sign-in";
        $this->recentlySignedIn($actor)->get($url)->assertOk()->assertDontSee('Family')->assertDontSee('Private')->assertDontSee($guest->email);
        $this->get("/applications/{$other->key}/access/sign-in")->assertNotFound();
        $this->post("$url/preview", ['email' => $guest->email, 'effect' => 'deny'])->assertStatus(422);
        foreach ([$this->admin, $actor, $peer, $guest] as $target) {
            $this->post("$url/preview", ['email' => $target->email])->assertSessionHasErrors('access');
        }
        $this->post("$url/preview", ['group_id' => $child])->assertSessionHasErrors('access');
        foreach (ApplicationAccessEntry::all() as $entry) {
            $this->post("$url/preview", ['entry_id' => $entry->id])->assertSessionHasErrors('access');
        }
        $this->assertTrue($this->admin->refresh()->hasRole('admin'));
    }

    public function test_sign_in_managers_need_current_authority_and_the_same_members_even_when_the_count_matches(): void
    {
        [$app,$client] = $this->application();
        $actor = $this->signInManager($app);
        $guest = User::factory()->create();
        $other = User::factory()->create();
        $group = $this->group('Family', [$guest]);
        $this->entry($app, ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow', 'verb' => 'offer_group']);
        $url = "/applications/{$app->key}/access/sign-in";
        $this->actingAs($actor)->get($url)->assertSee('Sign in again')->assertDontSee('Family');
        $this->post("$url/preview", ['group_id' => $group])->assertForbidden();
        $preview = $this->recentlySignedIn($actor)->post("$url/preview", ['group_id' => $group])->assertOk();
        $this->asAdmin()->deleteJson("/api/admin/groups/$group/members/$guest->id")->assertOk();
        $this->asAdmin()->putJson("/api/admin/groups/$group/members/$other->id")->assertOk();
        $this->recentlySignedIn($actor)->post("$url/apply", ['confirmation' => $preview->viewData('token')])->assertConflict();
        $this->assertFalse($this->allows($other, $client));

        $preview = $this->post("$url/preview", ['email' => $guest->email])->assertOk();
        $guest->forceFill(['user_role' => 'admin'])->save();
        $this->post("$url/apply", ['confirmation' => $preview->viewData('token')])->assertNotFound();
        $this->assertFalse($this->allows($guest, $client));

        $preview = $this->post("$url/preview", ['email' => $other->email])->assertOk();
        $this->entry($app, ['principal' => 'person', 'subject' => $actor->id, 'verb' => 'manage_sign_in', 'effect' => 'deny']);
        $this->recentlySignedIn($actor)->post("$url/apply", ['confirmation' => $preview->viewData('token')])->assertNotFound();
        $this->get($url)->assertNotFound();
        $this->assertFalse($this->allows($other, $client));
    }

    /**
     * A registered application, governed by its access list. `$legacy` leaves it as an older
     * directory had it: not yet upgraded, so `LegacyAccessUpgrade` still moves its grants.
     *
     * @return array{0: RegisteredApplication, 1: string, 2?: string}
     */
    private function application(int $clients = 1, bool $legacy = false): array
    {
        $application = RegisteredApplication::query()->create([
            'key' => 'example-'.Str::lower(Str::random(6)),
            'name' => 'Example Application',
            'launch_url' => 'https://app.example.test',
            'enabled' => true,
        ]);
        if (! $legacy) {
            $application->forceFill(['access_list_enabled_at' => now()])->save();
        }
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
    private function entry(RegisteredApplication $application, array $entry): TestResponse
    {
        return $this->asAdmin()->putJson("/api/admin/applications/{$application->key}/access/entries", $entry)->assertOk();
    }

    private function asAdmin(): self
    {
        return $this->actingAs($this->admin);
    }

    /** @param list<User> $members */
    private function group(string $name, array $members = []): int
    {
        $id = (int) $this->asAdmin()->postJson('/api/admin/groups', ['name' => $name, 'description' => null])
            ->assertCreated()
            ->json('group.id');
        foreach ($members as $member) {
            $this->asAdmin()->putJson("/api/admin/groups/{$id}/members/{$member->id}")->assertOk();
        }

        return $id;
    }

    /** A grant row as the retired grants-and-groups model wrote it, around every list. */
    private function legacyGrant(User $user, string $clientId, bool $direct): void
    {
        DB::table('oauth_client_grants')->insert(['subject' => $user->id, 'oauth_client_id' => $clientId, 'direct' => $direct, 'created_at' => now(), 'updated_at' => now()]);
    }

    /** A group-to-client link as the retired model kept it. */
    private function legacyLink(int $groupId, string $clientId): void
    {
        DB::table('access_group_clients')->insert(['access_group_id' => $groupId, 'oauth_client_id' => $clientId, 'created_at' => now(), 'updated_at' => now()]);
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
