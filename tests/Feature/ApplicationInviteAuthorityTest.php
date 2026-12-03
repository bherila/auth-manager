<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\AccessListAdministration;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\AccessLists\InviteAuthority;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use BWH\AuthManager\Services\Invitations\ApplicationInvitationRefused;
use BWH\AuthManager\Services\Invitations\RequestingClient;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Validation\ValidationException;
use Laravel\Passport\ClientRepository;
use Tests\TestCase;

/** The `invite` verb and invite allowances: who may invite to an application, and how many. */
class ApplicationInviteAuthorityTest extends TestCase
{
    use RefreshDatabase;

    private const ACCESS = '/api/admin/applications/synthetic-app/access';

    private User $admin;

    private User $member;

    private PassportClient $client;

    private RegisteredApplication $application;

    protected function setUp(): void
    {
        parent::setUp();
        Mail::fake();
        $this->admin = User::factory()->create(['user_role' => 'admin']);
        $this->member = User::factory()->create(['user_role' => 'user']);
        $this->client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Synthetic Application', ['https://app.example.test/auth/callback']);
        $this->application = RegisteredApplication::query()->create(['key' => 'synthetic-app', 'name' => 'Synthetic Application', 'launch_url' => 'https://app.example.test', 'enabled' => true]);
        $this->application->clients()->attach($this->client->id);
        // Inviters must be able to sign in: everyone here can, through All users.
        app(AccessListAdministration::class)->activate($this->application, apply: true);
        $this->application = $this->application->fresh();
        app(ApplicationAccessLists::class)->put($this->application, ApplicationAccessEntry::PRINCIPAL_ALL_USERS,
            ApplicationAccessEntry::EFFECT_ALLOW, ApplicationAccessEntry::SOURCE_ADMINISTRATOR);
    }

    public function test_without_invite_entries_invitations_follow_the_rules_they_had(): void
    {
        $this->assertFalse(app(InviteAuthority::class)->inForce($this->application));

        $this->invite($this->member, 'first@example.test');

        $this->assertSame(1, AccessInvitation::query()->count());
    }

    public function test_once_in_force_only_people_the_list_allows_may_invite_and_deny_wins(): void
    {
        $group = (int) $this->actingAs($this->admin)->postJson('/api/admin/groups', ['name' => 'Hosts', 'description' => null])->json('group.id');
        $this->actingAs($this->admin)->putJson("/api/admin/groups/{$group}/members/{$this->member->id}")->assertOk();
        $this->actingAs($this->admin)->putJson(self::ACCESS.'/entries', ['verb' => 'invite', 'principal' => 'group', 'group_id' => $group, 'effect' => 'allow'])
            ->assertOk()
            ->assertJsonPath('invite.in_force', true)
            ->assertJsonPath('invite.entries.0.principal', 'group')
            ->assertJsonCount(1, 'entries', 'The access entries are only All users.');
        $outsider = User::factory()->create(['user_role' => 'user']);

        $this->invite($this->member, 'guest@example.test');
        $this->assertRefused($outsider, 'other@example.test', 'invite_not_permitted');

        $this->actingAs($this->admin)->putJson(self::ACCESS.'/entries', ['verb' => 'invite', 'principal' => 'person', 'subject' => $this->member->id, 'effect' => 'deny'])->assertOk();
        $this->assertRefused($this->member, 'second@example.test', 'invite_not_permitted');
        $this->actingAs($this->admin)->getJson(self::ACCESS."/effective/{$this->member->id}")
            ->assertJsonPath('invite.in_force', true)
            ->assertJsonPath('invite.allowed', false)
            ->assertJsonPath('invite.deciding.0.effect', 'deny');
    }

    public function test_someone_who_cannot_sign_in_cannot_invite(): void
    {
        $this->allowAllUsersToInvite();
        $this->actingAs($this->admin)->putJson(self::ACCESS.'/entries', ['principal' => 'person', 'subject' => $this->member->id, 'effect' => 'deny'])->assertOk();

        $this->assertRefused($this->member, 'guest@example.test', 'invite_not_permitted');
        $this->actingAs($this->admin)->getJson(self::ACCESS."/effective/{$this->member->id}")
            ->assertJsonPath('invite.has_access', false)
            ->assertJsonPath('invite.error', 'invite_not_permitted');
    }

    public function test_an_invite_entry_changes_no_grant(): void
    {
        $outsider = User::factory()->create(['user_role' => 'user']);
        $this->actingAs($this->admin)->putJson(self::ACCESS.'/entries', ['principal' => 'person', 'subject' => $outsider->id, 'effect' => 'deny'])->assertOk();
        $before = DB::table('oauth_client_grants')->orderBy('subject')->get()->toArray();

        $this->actingAs($this->admin)->putJson(self::ACCESS.'/entries', ['verb' => 'invite', 'principal' => 'person', 'subject' => $outsider->id, 'effect' => 'allow'])
            ->assertOk()
            ->assertJsonPath('changed.granted', []);

        $this->assertEquals($before, DB::table('oauth_client_grants')->orderBy('subject')->get()->toArray());
        $this->assertFalse(DB::table('oauth_client_grants')->where('subject', $outsider->id)->exists());
    }

    public function test_everyone_cannot_be_given_invite(): void
    {
        $this->actingAs($this->admin)->putJson(self::ACCESS.'/entries', ['verb' => 'invite', 'principal' => 'everyone', 'effect' => 'allow'])
            ->assertUnprocessable()->assertJsonValidationErrors('principal');
    }

    public function test_an_allowance_is_spent_and_refused_when_spent_or_expired(): void
    {
        $this->allowAllUsersToInvite();
        $this->actingAs($this->admin)->putJson(self::ACCESS."/allowances/{$this->member->id}", ['remaining' => 2])
            ->assertOk()->assertJsonPath('invite.allowances.0.remaining', 2);

        $this->invite($this->member, 'one@example.test', via: true);
        $this->invite($this->member, 'two@example.test', via: true);
        $this->assertRefused($this->member, 'three@example.test', 'invite_allowance_spent');
        $this->assertSame(0, $this->remaining($this->member));

        $this->actingAs($this->admin)->putJson(self::ACCESS."/allowances/{$this->member->id}", ['remaining' => 5, 'expires_at' => now()->addDay()->toIso8601String()])->assertOk();
        $this->travel(2)->days();
        $this->assertRefused($this->member, 'four@example.test', 'invite_allowance_expired');
        $this->actingAs($this->admin)->getJson(self::ACCESS."/effective/{$this->member->id}")
            ->assertJsonPath('invite.error', 'invite_allowance_expired');
    }

    public function test_the_default_allowance_is_given_at_the_first_invitation(): void
    {
        $this->allowAllUsersToInvite();
        $this->actingAs($this->admin)->putJson(self::ACCESS.'/invite-settings', ['default_allowance' => 1])
            ->assertOk()->assertJsonPath('invite.default_allowance', 1);
        $this->actingAs($this->admin)->getJson(self::ACCESS."/effective/{$this->member->id}")
            ->assertJsonPath('invite.allowance.from_default', true)
            ->assertJsonPath('invite.allowance.remaining', 1);
        $this->assertSame(0, DB::table('application_invite_allowances')->count(), 'Explaining writes nothing.');

        $this->invite($this->member, 'one@example.test', via: true);
        $this->assertRefused($this->member, 'two@example.test', 'invite_allowance_spent');
        $this->assertDatabaseHas('application_invite_allowances', ['subject' => $this->member->id, 'remaining' => 0, 'issued_by' => null]);
    }

    public function test_replacing_ones_own_invitation_spends_nothing_and_revoking_gives_it_back(): void
    {
        $this->allowAllUsersToInvite();
        $this->actingAs($this->admin)->putJson(self::ACCESS."/allowances/{$this->member->id}", ['remaining' => 1])->assertOk();

        $this->invite($this->member, 'guest@example.test', via: true);
        $this->invite($this->member, 'guest@example.test', via: true);
        $this->assertSame(0, $this->remaining($this->member));

        $pending = AccessInvitation::query()->whereNotNull('pending_key')->sole();
        app(AccessInvitationService::class)->revoke(Request::create('/'), $this->member, $pending, new RequestingClient((string) $this->client->id));
        $this->assertSame(1, $this->remaining($this->member));
    }

    public function test_superseding_someone_elses_invitation_gives_theirs_back(): void
    {
        $this->allowAllUsersToInvite();
        $other = User::factory()->create(['user_role' => 'user']);
        foreach ([$this->member, $other] as $person) {
            $this->actingAs($this->admin)->putJson(self::ACCESS."/allowances/{$person->id}", ['remaining' => 1])->assertOk();
        }

        $this->invite($this->member, 'guest@example.test', via: true);
        $this->invite($other, 'guest@example.test', via: true);

        $this->assertSame(1, $this->remaining($this->member));
        $this->assertSame(0, $this->remaining($other));
    }

    public function test_a_provider_administrator_on_the_providers_pages_is_not_limited(): void
    {
        $this->allowAllUsersToInvite();
        $this->actingAs($this->admin)->putJson(self::ACCESS.'/entries', ['verb' => 'invite', 'principal' => 'administrators', 'effect' => 'deny'])->assertOk();

        $this->invite($this->admin, 'guest@example.test');
        $this->assertRefused($this->admin, 'other@example.test', 'invite_not_permitted', providerSide: false);
    }

    public function test_a_refusal_spends_nothing_and_writes_nothing(): void
    {
        $this->allowAllUsersToInvite();
        $this->actingAs($this->admin)->putJson(self::ACCESS."/allowances/{$this->member->id}", ['remaining' => 0])->assertOk();

        $this->assertRefused($this->member, 'guest@example.test', 'invite_allowance_spent');

        $this->assertSame(0, AccessInvitation::query()->count());
        $this->assertSame(0, $this->remaining($this->member));
    }

    public function test_allowances_are_validated_and_audited_and_removed(): void
    {
        $this->actingAs($this->admin)->putJson(self::ACCESS."/allowances/{$this->member->id}", ['remaining' => -1])->assertUnprocessable();
        $this->actingAs($this->admin)->putJson(self::ACCESS."/allowances/{$this->member->id}", ['remaining' => AccessListAdministration::MAX_ALLOWANCE + 1])->assertUnprocessable();
        $this->actingAs($this->admin)->putJson(self::ACCESS."/allowances/{$this->member->id}", ['remaining' => 1, 'expires_at' => now()->subDay()->toIso8601String()])->assertUnprocessable();
        $this->actingAs($this->admin)->putJson(self::ACCESS.'/invite-settings', [])->assertUnprocessable();
        $this->actingAs($this->member)->putJson(self::ACCESS."/allowances/{$this->member->id}", ['remaining' => 9])->assertForbidden();

        $this->actingAs($this->admin)->putJson(self::ACCESS."/allowances/{$this->member->id}", ['remaining' => 3])->assertOk();
        $this->actingAs($this->admin)->deleteJson(self::ACCESS."/allowances/{$this->member->id}")->assertOk()->assertJsonCount(0, 'invite.allowances');
        $this->actingAs($this->admin)->deleteJson(self::ACCESS."/allowances/{$this->member->id}")->assertNotFound();

        $this->assertDatabaseHas('auth_audit_log', ['event' => AccessListAdministration::EVENT_ALLOWANCE_SET, 'acting_user_id' => $this->admin->id]);
        $this->assertDatabaseHas('auth_audit_log', ['event' => AccessListAdministration::EVENT_ALLOWANCE_REMOVED, 'acting_user_id' => $this->admin->id]);
    }

    public function test_a_list_with_invite_entries_cannot_be_deactivated_until_they_go(): void
    {
        $this->allowAllUsersToInvite();

        $this->expectException(ValidationException::class);
        $this->expectExceptionMessage('Remove the invite entries first');
        app(AccessListAdministration::class)->deactivate($this->application);
    }

    public function test_a_directory_copy_carries_invite_entries_allowances_and_the_default(): void
    {
        $this->allowAllUsersToInvite();
        $this->actingAs($this->admin)->putJson(self::ACCESS.'/invite-settings', ['default_allowance' => 4])->assertOk();
        $this->actingAs($this->admin)->putJson(self::ACCESS."/allowances/{$this->member->id}", ['remaining' => 2])->assertOk();
        config(['app.url' => 'https://id.example.test', 'bherila-auth.passkeys.rp_id' => 'example.test']);

        $snapshot = app(DirectoryTransfer::class)->snapshot();

        $entries = array_map(DirectoryArchive::unpackRow(...), $snapshot['tables']['application_access_entries']);
        $this->assertContains('invite', array_column($entries, 'verb'));
        $allowances = array_map(DirectoryArchive::unpackRow(...), $snapshot['tables']['application_invite_allowances']);
        $this->assertSame([2], array_map('intval', array_column($allowances, 'remaining')));
        $applications = array_map(DirectoryArchive::unpackRow(...), $snapshot['tables']['registered_applications']);
        $this->assertSame([4], array_map('intval', array_column($applications, 'default_invite_allowance')));
        $this->expectExceptionMessage('The target directory is not fresh');
        app(DirectoryTransfer::class)->import('synthetic', $snapshot, false);
    }

    private function allowAllUsersToInvite(): void
    {
        $this->actingAs($this->admin)->putJson(self::ACCESS.'/entries', ['verb' => 'invite', 'principal' => 'all_users', 'effect' => 'allow'])->assertOk();
        $this->application = $this->application->fresh();
    }

    private function invite(User $inviter, string $email, bool $via = false): AccessInvitation
    {
        return app(AccessInvitationService::class)->create(Request::create('/'), $inviter, $this->application->fresh(), $email,
            ['application_admin' => false, 'workspaces' => []], $via ? new RequestingClient((string) $this->client->id) : null)->invitation;
    }

    private function assertRefused(User $inviter, string $email, string $error, bool $providerSide = true): void
    {
        try {
            $this->invite($inviter, $email, via: true);
            $this->fail('The invitation was not refused.');
        } catch (ApplicationInvitationRefused $refused) {
            $this->assertSame([$error, 403], [$refused->error, $refused->status]);
        }
        if ($providerSide && $error === 'invite_not_permitted') {
            try {
                $this->invite($inviter, $email);
                $this->fail('The provider-side invitation was not refused.');
            } catch (ValidationException $refused) {
                $this->assertArrayHasKey('email', $refused->errors());
            }
        }
    }

    private function remaining(User $person): int
    {
        return (int) DB::table('application_invite_allowances')->where('subject', $person->id)->value('remaining');
    }
}
