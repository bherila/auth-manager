<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\AccessLists\LegacyAccessUpgrade;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Laravel\Passport\ClientRepository;
use Tests\TestCase;

/** Admissions record, once, how each person first gained access to an application. */
class ApplicationAdmissionsTest extends TestCase
{
    use RefreshDatabase;

    private const ENDPOINT = '/api/reconciliation/admissions';

    private User $admin;

    private PassportClient $client;

    private RegisteredApplication $application;

    protected function setUp(): void
    {
        parent::setUp();
        $this->admin = User::factory()->create(['user_role' => 'admin']);
        $this->client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Synthetic Application', ['https://app.example.test/auth/callback']);
        $this->application = RegisteredApplication::query()->create(['key' => 'synthetic-app', 'name' => 'Synthetic Application', 'launch_url' => 'https://app.example.test', 'enabled' => true]);
        $this->application->clients()->attach($this->client->id);
    }

    public function test_an_invitation_admission_records_the_inviter_and_is_never_rewritten(): void
    {
        $this->activate();
        $inviter = User::factory()->create(['user_role' => 'user']);
        $person = User::factory()->create(['user_role' => 'user']);

        app(OAuthClientGrantService::class)->grant((string) $person->id, (string) $this->client->id, ApplicationAccessEntry::SOURCE_INVITATION, (int) $inviter->id, '42');

        $this->assertDatabaseHas('application_admissions', ['subject' => $person->id, 'source' => 'invitation', 'source_id' => '42', 'invited_by' => $inviter->id]);

        $tree = '/api/admin/applications/synthetic-app/access/referrals';
        $this->actingAs($person)->getJson($tree)->assertForbidden();
        $outsider = User::factory()->create(['name' => 'Outside Member']);
        $response = $this->actingAs($this->admin)->getJson($tree)->assertOk()
            ->assertJsonFragment(['id' => $person->id, 'parent' => $inviter->id, 'source' => 'invitation'])
            ->assertDontSee($outsider->name)->assertDontSee($person->email);
        $this->assertTrue($response->headers->hasCacheControlDirective('no-store'));

        $group = (int) $this->actingAs($this->admin)->postJson('/api/admin/groups', ['name' => 'Staff', 'description' => null])->json('group.id');
        $this->actingAs($this->admin)->putJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk();
        $this->actingAs($this->admin)->putJson('/api/admin/applications/synthetic-app/access/entries', ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow'])->assertOk();
        $this->actingAs($this->admin)->deleteJson("/api/admin/users/{$person->id}/clients/{$this->client->id}")->assertOk();
        $this->actingAs($this->admin)->putJson('/api/admin/applications/synthetic-app/access/entries', ['principal' => 'person', 'subject' => $person->id, 'effect' => 'allow'])->assertOk();

        $this->assertSame(1, DB::table('application_admissions')->where('subject', $person->id)->count());
        $this->assertDatabaseHas('application_admissions', ['subject' => $person->id, 'source' => 'invitation', 'invited_by' => $inviter->id]);
    }

    public function test_an_admission_through_a_principal_records_the_principal(): void
    {
        $this->activate();
        $member = User::factory()->create(['user_role' => 'user']);
        $group = (int) $this->actingAs($this->admin)->postJson('/api/admin/groups', ['name' => 'Staff', 'description' => null])->json('group.id');
        $this->actingAs($this->admin)->putJson("/api/admin/groups/{$group}/members/{$member->id}")->assertOk();
        $this->actingAs($this->admin)->putJson('/api/admin/applications/synthetic-app/access/entries', ['principal' => 'group', 'group_id' => $group, 'effect' => 'allow'])->assertOk();
        $this->actingAs($this->admin)->putJson('/api/admin/applications/synthetic-app/access/entries', ['principal' => 'all_users', 'effect' => 'allow'])->assertOk();

        $this->assertDatabaseHas('application_admissions', ['subject' => $member->id, 'source' => 'group', 'source_id' => (string) $group, 'invited_by' => null]);
        $this->assertDatabaseHas('application_admissions', ['subject' => $this->admin->id, 'source' => 'all_users']);
        $this->actingAs($this->admin)->getJson("/api/admin/applications/synthetic-app/access/effective/{$member->id}")
            ->assertJsonPath('admission.source', 'group');
    }

    public function test_the_legacy_upgrade_records_current_holders_from_an_accepted_invitation_or_their_first_grant(): void
    {
        $inviter = User::factory()->create(['user_role' => 'user']);
        $invited = User::factory()->create(['user_role' => 'user']);
        $earlier = User::factory()->create(['user_role' => 'user']);
        // Grants as the retired grants-and-groups model wrote them, before the list existed.
        DB::table('oauth_client_grants')->insert([
            ['subject' => $invited->id, 'oauth_client_id' => $this->client->id, 'direct' => true, 'created_at' => now(), 'updated_at' => now()],
            ['subject' => $earlier->id, 'oauth_client_id' => $this->client->id, 'direct' => true, 'created_at' => '2025-03-04 05:06:07', 'updated_at' => now()],
        ]);
        DB::table('access_invitations')->insert([
            'id' => 7, 'application' => 'synthetic-app', 'email' => 'invited@example.test', 'email_normalized' => 'invited@example.test',
            'token_hash' => hash('sha256', 'synthetic'), 'inviter_id' => $inviter->id, 'inviter_credential_version' => 0,
            'access' => json_encode(['application_admin' => false, 'workspaces' => []]), 'expires_at' => now()->addDay(),
            'accepted_at' => '2026-01-02 03:04:05', 'accepted_user_id' => $invited->id, 'created_at' => now(), 'updated_at' => now(),
        ]);
        $this->assertSame(0, DB::table('application_admissions')->count());

        $this->activate();

        $this->assertSame(2, DB::table('application_admissions')->count());
        $this->assertDatabaseHas('application_admissions', ['subject' => $invited->id, 'source' => 'invitation', 'source_id' => '7', 'invited_by' => $inviter->id]);
        $this->assertSame('2026-01-02 03:04:05', (string) DB::table('application_admissions')->where('subject', $invited->id)->value('admitted_at'));
        $this->assertDatabaseHas('application_admissions', ['subject' => $earlier->id, 'source' => 'migration', 'invited_by' => null]);
        $this->assertSame('2025-03-04 05:06:07', (string) DB::table('application_admissions')->where('subject', $earlier->id)->value('admitted_at'));
    }

    public function test_an_application_reads_only_its_own_admissions_by_subject_in_pages(): void
    {
        $this->activate();
        $inviter = User::factory()->create(['user_role' => 'user', 'subject' => '01JSYNTHETICINVITERAAAAAAA']);
        $people = User::factory()->count(3)->create(['user_role' => 'user']);
        foreach ($people as $person) {
            app(OAuthClientGrantService::class)->grant((string) $person->id, (string) $this->client->id, ApplicationAccessEntry::SOURCE_INVITATION, (int) $inviter->id);
        }
        $other = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Other Application', ['https://other.example.test/auth/callback']);
        $otherApplication = RegisteredApplication::query()->create(['key' => 'other-app', 'name' => 'Other', 'launch_url' => 'https://other.example.test', 'enabled' => true]);
        $otherApplication->clients()->attach($other->id);

        $first = $this->withBasicAuth((string) $this->client->id, (string) $this->client->plainSecret)
            ->getJson(self::ENDPOINT.'?limit=2')
            ->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJsonPath('contract_version', 1)
            ->assertJsonPath('application', 'synthetic-app')
            ->assertJsonCount(2, 'admissions')
            ->assertJsonPath('admissions.0.subject', $people[0]->providerSubject())
            ->assertJsonPath('admissions.0.source', 'invitation')
            ->assertJsonPath('admissions.0.invited_by', '01JSYNTHETICINVITERAAAAAAA');
        $this->assertArrayNotHasKey('source_id', $first->json('admissions.0'));
        $this->withBasicAuth((string) $this->client->id, (string) $this->client->plainSecret)
            ->getJson(self::ENDPOINT.'?limit=2&after='.$first->json('next_after'))
            ->assertOk()
            ->assertJsonCount(1, 'admissions')
            ->assertJsonPath('next_after', null);
        $this->withBasicAuth((string) $this->client->id, (string) $this->client->plainSecret)
            ->getJson(self::ENDPOINT.'?subject='.$people[1]->providerSubject())
            ->assertOk()
            ->assertJsonCount(1, 'admissions')
            ->assertJsonPath('admissions.0.subject', $people[1]->providerSubject());

        $this->withBasicAuth((string) $other->id, (string) $other->plainSecret)->getJson(self::ENDPOINT)
            ->assertOk()->assertJsonPath('application', 'other-app')->assertJsonCount(0, 'admissions');
        $otherApplication->forceFill(['enabled' => false])->save();
        $this->withBasicAuth((string) $other->id, (string) $other->plainSecret)->getJson(self::ENDPOINT)
            ->assertNotFound()->assertJsonPath('error', 'application_has_no_access_list');
        $unregistered = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Unregistered Application', ['https://unregistered.example.test/auth/callback']);
        $this->withBasicAuth((string) $unregistered->id, (string) $unregistered->plainSecret)->getJson(self::ENDPOINT)
            ->assertNotFound()->assertJsonPath('error', 'application_has_no_access_list');
        $this->withBasicAuth((string) $this->client->id, 'wrong-secret')->getJson(self::ENDPOINT)->assertUnauthorized();
    }

    public function test_a_directory_copy_carries_admissions(): void
    {
        $this->activate();
        $person = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $person->id, (string) $this->client->id, ApplicationAccessEntry::SOURCE_INVITATION, (int) $this->admin->id);
        config(['app.url' => 'https://id.example.test', 'bherila-auth.passkeys.rp_id' => 'example.test']);
        $snapshot = app(DirectoryTransfer::class)->snapshot();

        $rows = array_map(DirectoryArchive::unpackRow(...), $snapshot['tables']['application_admissions']);
        $this->assertSame([(string) $person->id], array_column($rows, 'subject'));
        $this->assertSame([(string) $this->admin->id], array_column($rows, 'invited_by'));
        // Validation, admissions included, passes; only the target's freshness stops it.
        $this->expectExceptionMessage('The target directory is not fresh');
        app(DirectoryTransfer::class)->import('synthetic', $snapshot, false);
    }

    public function test_admission_lookups_are_pure_reads_for_people_the_list_does_not_allow(): void
    {
        $this->activate();
        $person = User::factory()->create(['user_role' => 'user']);

        $this->assertNull(app(ApplicationAccessLists::class)->admit($person, $this->application->fresh()));
        $this->assertSame(0, DB::table('application_admissions')->where('subject', $person->id)->count());
    }

    /** Move the application, registered as an older directory had it, onto its access list. */
    private function activate(): void
    {
        app(LegacyAccessUpgrade::class)->run();
        $this->application = $this->application->fresh();
    }
}
