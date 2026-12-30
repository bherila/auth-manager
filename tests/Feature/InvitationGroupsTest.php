<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Mail\AccessInvitationMail;
use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessGroupService;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use BWH\AuthManager\Services\Invitations\InvitationAudit;
use BWH\AuthManager\Services\Invitations\InvitationGroups;
use BWH\AuthManager\Services\Invitations\RequestingClient;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Illuminate\Validation\ValidationException;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Tests\TestCase;

/**
 * Access groups on an invitation: who may choose them, what is checked again when the person
 * accepts, and what they never give (docs/access-groups.md, "Joining by invitation").
 */
class InvitationGroupsTest extends TestCase
{
    use RefreshDatabase;

    private const ROLES = ['application_admin' => false, 'workspaces' => [['id' => 'workspace-a', 'role' => 'sender']]];

    private User $admin;

    /** @var array<string, string> client id by application key */
    private array $clients = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        config(['mail.default' => 'smtp', 'delegated-access.invitations.enabled' => true]);
        Mail::fake();
        foreach (['invited-app', 'first-app', 'second-app'] as $key) {
            $client = PassportClient::create(['id' => (string) Str::uuid(), 'name' => $key, 'secret' => 'example-secret',
                'grant_types' => ['authorization_code'], 'redirect_uris' => ["https://{$key}.example.test/callback"], 'revoked' => false]);
            RegisteredApplication::create(['key' => $key, 'name' => $key, 'launch_url' => "https://{$key}.example.test", 'enabled' => true])
                ->clients()->attach($client->id);
            $this->clients[$key] = (string) $client->id;
        }
        $this->admin = User::factory()->create(['name' => 'Example Administrator', 'user_role' => 'admin']);
    }

    public function test_an_invited_person_joins_the_groups_and_gets_every_application_they_give(): void
    {
        $first = $this->group('Synthetic Staff', 'first-app');
        $second = $this->group('Synthetic Reviewers', 'second-app');
        [$invitation, $link] = $this->invite('person@example.test', [$second->id, $first->id]);
        $this->assertSame([$first->id, $second->id], $invitation->groupIds());
        $this->assertSame(0, DB::table('access_group_members')->count(), 'Nothing happens until they accept.');

        $person = $this->acceptAsNewPerson($link, 'person@example.test');

        $this->assertSame([$first->id, $second->id], $this->groupsOf($person));
        $this->assertSame(['first-app' => true, 'invited-app' => true, 'second-app' => true], $this->access($person));
        $this->assertSame([['id' => $first->id, 'outcome' => 'joined'], ['id' => $second->id, 'outcome' => 'joined']], $invitation->fresh()->groups_outcome);

        $joined = AuthAuditLog::query()->where('event', AccessGroupService::EVENT_MEMBER_ADDED)->get();
        $this->assertSame([$this->admin->id, $this->admin->id], $joined->pluck('acting_user_id')->all());
        $this->assertSame([$person->id, $person->id], $joined->pluck('user_id')->all());
        $this->assertSame([[$this->clients['first-app']], [$this->clients['second-app']]], $joined->pluck('metadata.granted_oauth_client_ids')->all());
        $this->assertSame([$invitation->id, $invitation->id], $joined->pluck('metadata.invitation_id')->all());

        $created = AuthAuditLog::query()->where('event', InvitationAudit::CREATED)->sole();
        $this->assertSame([$first->id, $second->id], $created->metadata['access_group_ids']);
        $outcome = AuthAuditLog::query()->where('event', InvitationAudit::GROUPS_JOINED)->sole();
        $this->assertTrue($outcome->succeeded);
        $this->assertSame($invitation->id, $outcome->metadata['invitation_id']);
        // The invitation's own rows name groups and people by id only.
        $rows = AuthAuditLog::query()->where('event', 'like', 'access_invitation_%')->get()->pluck('metadata')->toJson();
        $this->assertStringNotContainsString('Synthetic', $rows);
        $this->assertStringNotContainsString('person@example.test', $rows);
    }

    public function test_choosing_groups_takes_an_active_administrator_with_current_credentials(): void
    {
        $group = $this->group('Synthetic Staff', 'first-app');
        $manager = User::factory()->create(['user_role' => 'user']);
        $disabled = User::factory()->create(['user_role' => 'admin', 'disabled_at' => now()]);
        $reset = User::factory()->create(['user_role' => 'admin']);
        DB::table('users')->where('id', $reset->id)->increment('credential_version');

        foreach ([403 => [$manager, $disabled], 409 => [$reset]] as $status => $people) {
            foreach ($people as $person) {
                try {
                    $this->invite('person@example.test', [$group->id], $person);
                    $this->fail('The groups were accepted.');
                } catch (HttpException $refusal) {
                    $this->assertSame($status, $refusal->getStatusCode());
                }
            }
        }
        try {
            $this->invite('person@example.test', [$group->id, $group->id + 1]);
            $this->fail('A group that does not exist was accepted.');
        } catch (ValidationException $refusal) {
            $this->assertArrayHasKey('groups', $refusal->errors());
        }
        $this->assertSame(0, AccessInvitation::query()->count());
        Mail::assertNothingSent();

        // Without groups the same manager's invitation is made as before.
        [$invitation] = $this->invite('person@example.test', [], $manager);
        $this->assertNull($invitation->access_group_ids);
    }

    /** @return array<string, array{string}> */
    public static function lostAuthority(): array
    {
        return ['demoted' => ['demoted'], 'disabled' => ['disabled'], 'deleted' => ['deleted'], 'credentials reset' => ['reset'], 'purged' => ['purged']];
    }

    #[DataProvider('lostAuthority')]
    public function test_groups_are_not_given_when_whoever_chose_them_no_longer_could(string $how): void
    {
        $group = $this->group('Synthetic Staff', 'first-app');
        [$invitation, $link] = $this->invite('person@example.test', [$group->id]);
        match ($how) {
            'demoted' => DB::table('users')->where('id', $this->admin->id)->update(['user_role' => 'user']),
            'disabled' => DB::table('users')->where('id', $this->admin->id)->update(['disabled_at' => now()]),
            'deleted' => DB::table('users')->where('id', $this->admin->id)->update(['deleted_at' => now()]),
            'reset' => DB::table('users')->where('id', $this->admin->id)->increment('credential_version'),
            'purged' => $this->admin->forceDelete(),
        };

        $person = $this->acceptAsNewPerson($link, 'person@example.test');

        $this->assertSame([], $this->groupsOf($person));
        $this->assertSame(['first-app' => false, 'invited-app' => true, 'second-app' => false], $this->access($person));
        $this->assertSame([['id' => $group->id, 'outcome' => InvitationGroups::CHOOSER_NOT_AUTHORIZED]], $invitation->fresh()->groups_outcome);
        $audit = AuthAuditLog::query()->where('event', InvitationAudit::GROUPS_NOT_JOINED)->sole();
        $this->assertFalse($audit->succeeded);
        $this->assertSame([['id' => $group->id, 'outcome' => InvitationGroups::CHOOSER_NOT_AUTHORIZED]], $audit->metadata['access_groups']);
    }

    public function test_groups_never_make_anyone_a_provider_administrator_even_through_nesting(): void
    {
        // The strongest groups there are: one inside another that may administer an application.
        $inner = $this->group('Synthetic Inner', 'first-app');
        $outer = $this->group('Synthetic Outer', 'second-app');
        DB::table('access_group_nestings')->insert(['access_group_id' => $outer->id, 'member_group_id' => $inner->id, 'created_at' => now(), 'updated_at' => now()]);
        $first = RegisteredApplication::query()->where('key', 'first-app')->sole();
        app(ApplicationAccessLists::class)->put($first, ApplicationAccessEntry::PRINCIPAL_GROUP, ApplicationAccessEntry::EFFECT_ALLOW,
            ApplicationAccessEntry::SOURCE_ADMINISTRATOR, groupId: (int) $outer->id, verb: ApplicationAccessEntry::VERB_MANAGE);
        [, $link] = $this->invite('person@example.test', [$inner->id]);
        $person = $this->acceptAsNewPerson($link, 'person@example.test');

        // Exactly what adding an existing account to the group gives.
        $member = User::factory()->create(['user_role' => 'user']);
        app(AccessGroupService::class)->addMember($this->requestAs($this->admin), $this->admin, $inner, $member);
        $this->assertSame([...$this->access($member), 'invited-app' => true], $this->access($person));
        $this->assertTrue(app(ApplicationAccessLists::class)->allows($person, $first, ApplicationAccessEntry::VERB_MANAGE));

        $this->assertSame(['user'], $person->fresh()->roleNames());
        $this->assertFalse(app(InvitationGroups::class)->mayChoose($person->fresh()));
        $this->actingAs($person)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $person->credential_version])
            ->getJson('/api/admin/groups')->assertForbidden();
    }

    public function test_a_group_is_taken_as_it_is_when_the_person_accepts(): void
    {
        $deleted = $this->group('Synthetic Deleted', 'first-app');
        $changed = $this->group('Synthetic Changed', 'first-app');
        [$invitation, $link] = $this->invite('person@example.test', [$deleted->id, $changed->id]);
        app(AccessGroupService::class)->delete($this->requestAs($this->admin), $this->admin, $deleted);
        ApplicationAccessEntry::query()->where('access_group_id', $changed->id)->delete();
        $this->allow($changed, 'second-app');

        $person = $this->acceptAsNewPerson($link, 'person@example.test');

        $this->assertSame([$changed->id], $this->groupsOf($person));
        $this->assertSame(['first-app' => false, 'invited-app' => true, 'second-app' => true], $this->access($person));
        $this->assertSame([['id' => $deleted->id, 'outcome' => InvitationGroups::GROUP_DELETED], ['id' => $changed->id, 'outcome' => 'joined']], $invitation->fresh()->groups_outcome);
        $this->assertDatabaseHas('auth_audit_log', ['event' => InvitationAudit::GROUPS_NOT_JOINED, 'user_id' => $person->id, 'succeeded' => false]);
    }

    public function test_denies_and_opt_outs_win(): void
    {
        $person = User::factory()->create(['email' => 'person@example.test', 'user_role' => 'user']);
        $left = $this->group('Synthetic Default', 'second-app');
        $left->forceFill(['auto_join' => true])->save();
        $groups = app(AccessGroupService::class);
        $groups->addMember($this->requestAs($this->admin), $this->admin, $left, $person);
        $groups->removeMember($this->requestAs($this->admin), $this->admin, $left, $person);
        $allowed = $this->group('Synthetic Staff', 'first-app');
        $first = RegisteredApplication::query()->where('key', 'first-app')->sole();
        app(ApplicationAccessLists::class)->put($first, ApplicationAccessEntry::PRINCIPAL_PERSON, ApplicationAccessEntry::EFFECT_DENY,
            ApplicationAccessEntry::SOURCE_ADMINISTRATOR, subject: (int) $person->id);
        [$invitation, $link] = $this->invite('person@example.test', [$left->id, $allowed->id]);

        $this->acceptAs($person, $link)->assertRedirect('/invitations/accepted');

        $this->assertSame([$allowed->id], $this->groupsOf($person));
        $this->assertSame(['first-app' => false, 'invited-app' => true, 'second-app' => false], $this->access($person));
        $this->assertSame([['id' => $left->id, 'outcome' => InvitationGroups::OPTED_OUT], ['id' => $allowed->id, 'outcome' => 'joined']], $invitation->fresh()->groups_outcome);
        $this->assertDatabaseHas('access_group_opt_outs', ['access_group_id' => $left->id, 'subject' => $person->id]);
    }

    public function test_only_the_invited_account_gets_the_groups(): void
    {
        $group = $this->group('Synthetic Staff', 'first-app');
        $invited = User::factory()->create(['email' => 'person@example.test', 'user_role' => 'user']);
        $other = User::factory()->create(['email' => 'other@example.test', 'user_role' => 'user']);
        [$invitation, $link] = $this->invite('person@example.test', [$group->id]);

        // Signing in, with the invited address, is not accepting; nor is someone else opening the link.
        $this->actingAs($invited)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $invited->credential_version])->get('/');
        $this->acceptAs($other, $link)->assertRedirect($link);

        $this->assertTrue($invitation->fresh()->isPending());
        $this->assertSame(0, DB::table('access_group_members')->count());
    }

    public function test_a_link_someone_else_held_gives_no_groups_until_the_address_is_proven(): void
    {
        $group = $this->group('Synthetic Staff', 'first-app');
        [$unproven, $handedOver] = $this->invite('person@example.test', [$group->id]);
        // As after an email that failed: whoever sent it has the link.
        $unproven->forceFill(['link_handed_over' => true])->save();

        $person = $this->acceptAsNewPerson($handedOver, 'person@example.test');

        $this->assertSame([], $this->groupsOf($person));
        $this->assertSame([['id' => $group->id, 'outcome' => InvitationGroups::ADDRESS_NOT_PROVEN]], $unproven->fresh()->groups_outcome);

        // The same account, later invited by a link that went only to the address.
        [, $mailed] = $this->invite('person@example.test', [$group->id]);
        $this->acceptAs($person, $mailed)->assertRedirect('/invitations/accepted');
        $this->assertSame([$group->id], $this->groupsOf($person));
    }

    public function test_an_invitation_that_is_over_gives_nothing_and_a_new_one_does_not_inherit(): void
    {
        $group = $this->group('Synthetic Staff', 'first-app');
        $service = app(AccessInvitationService::class);
        [$revoked, $revokedLink] = $this->invite('revoked@example.test', [$group->id]);
        $service->revoke($this->requestAs($this->admin), $this->admin, $revoked);
        [$expired, $expiredLink] = $this->invite('expired@example.test', [$group->id]);
        $expired->forceFill(['expires_at' => now()->subMinute()])->save();
        [$superseded, $supersededLink] = $this->invite('person@example.test', [$group->id]);
        [$newer, $newerLink] = $this->invite('person@example.test', []);

        $this->assertSame(AccessInvitation::STATUS_REVOKED, $superseded->fresh()->status());
        $this->assertNull($newer->fresh()->access_group_ids);
        foreach ([$revokedLink, $expiredLink, $supersededLink] as $link) {
            $this->post($link.'/accept', $this->newPerson())->assertNotFound();
        }
        $person = $this->acceptAsNewPerson($newerLink, 'person@example.test');

        $this->assertSame(0, DB::table('access_group_members')->count());
        $this->assertFalse($this->access($person)['first-app']);
        $this->assertNull($newer->fresh()->groups_outcome);
    }

    public function test_sending_again_keeps_the_groups_as_their_choosers(): void
    {
        $group = $this->group('Synthetic Staff', 'first-app');
        [$invitation] = $this->invite('person@example.test', [$group->id]);
        $manager = User::factory()->create(['user_role' => 'user']);
        $application = RegisteredApplication::query()->where('key', 'invited-app')->sole();

        app(AccessInvitationService::class)->resend($this->requestAs($manager), $manager, $invitation, $application);

        $sent = $invitation->fresh();
        $this->assertSame([$manager->id, $this->admin->id], [$sent->inviter_id, $sent->groups_chosen_by]);
        $person = $this->acceptAsNewPerson($this->lastLink(), 'person@example.test');
        $this->assertSame([$group->id], $this->groupsOf($person));
    }

    public function test_a_test_login_joins_no_group(): void
    {
        $group = $this->group('Synthetic Staff', 'first-app');
        $person = User::factory()->create(['email' => 'person@example.test', 'user_role' => 'user', 'is_test_login' => true, 'test_login_expires_at' => now()->addDay()]);
        [$invitation, $link] = $this->invite('person@example.test', [$group->id]);

        $this->acceptAs($person, $link)->assertRedirect('/invitations/accepted');

        $this->assertSame([], $this->groupsOf($person));
        $this->assertSame([['id' => $group->id, 'outcome' => InvitationGroups::TEST_LOGIN]], $invitation->fresh()->groups_outcome);
    }

    public function test_groups_are_given_once(): void
    {
        $group = $this->group('Synthetic Staff', 'first-app');
        [$invitation, $link] = $this->invite('person@example.test', [$group->id]);
        $person = $this->acceptAsNewPerson($link, 'person@example.test');
        app(AccessGroupService::class)->removeMember($this->requestAs($this->admin), $this->admin, $group, $person);

        $this->acceptAs($person, $link)->assertNotFound();
        $application = RegisteredApplication::query()->where('key', 'invited-app')->sole();
        try {
            app(AccessInvitationService::class)->resend($this->requestAs($this->admin), $this->admin, $invitation, $application);
            $this->fail('An accepted invitation was sent again.');
        } catch (ValidationException) {
        }

        $this->assertSame([], $this->groupsOf($person));
        $this->assertFalse($this->access($person)['first-app']);
    }

    public function test_the_acceptance_and_the_groups_commit_together_or_not_at_all(): void
    {
        $group = $this->group('Synthetic Staff', 'first-app');
        [$invitation, $link] = $this->invite('person@example.test', [$group->id]);
        $fail = true;
        // After the membership and the access it gives are written.
        AuthAuditLog::creating(static function (AuthAuditLog $row) use (&$fail): void {
            throw_if($fail && $row->event === InvitationAudit::GROUPS_JOINED, RuntimeException::class, 'Synthetic failure.');
        });

        $this->post($link.'/accept', $this->newPerson())->assertServerError();
        $this->assertTrue($invitation->fresh()->isPending());
        $this->assertDatabaseMissing('users', ['email' => 'person@example.test']);
        $this->assertSame(0, DB::table('access_group_members')->count());
        $this->assertSame(0, DB::table('oauth_client_grants')->count());

        $fail = false;
        $person = $this->acceptAsNewPerson($link, 'person@example.test');
        $this->assertSame([$group->id], $this->groupsOf($person));
    }

    public function test_an_administrator_changes_the_groups_of_a_pending_invitation_and_answers_for_them(): void
    {
        $first = $this->group('Synthetic Staff', 'first-app');
        $second = $this->group('Synthetic Reviewers', 'second-app');
        $manager = User::factory()->create(['user_role' => 'user']);
        [$invitation, $link] = $this->invite('person@example.test', [], $manager);
        $before = $invitation->fresh();
        $this->signedInAs($this->admin);

        $this->changeGroups($invitation, [$first->id])->assertOk()->assertHeader('Cache-Control', 'no-store, private')
            ->assertJsonPath('pending.0.group_ids', [$first->id])->assertJsonPath('pending.0.source', 'person')->assertJsonPath('pending.0.groups_lapsed', false);

        $after = $invitation->fresh();
        foreach (['token_hash', 'expires_at', 'inviter_id', 'inviter_credential_version', 'access', 'send_count'] as $kept) {
            $this->assertEquals($before->{$kept}, $after->{$kept}, $kept);
        }
        Mail::assertSent(AccessInvitationMail::class, 1);

        // Whoever saves them last answers for them, so the first chooser may leave.
        DB::table('users')->where('id', $this->admin->id)->update(['user_role' => 'user']);
        $editor = User::factory()->create(['user_role' => 'admin']);
        $this->signedInAs($editor);
        $this->getJson('/api/admin/applications/invited-app/access/invitations')->assertOk()->assertJsonPath('pending.0.groups_lapsed', true);
        $this->changeGroups($invitation, [$first->id])->assertJsonPath('pending.0.groups_lapsed', false);
        $this->changeGroups($invitation, [$second->id])->assertOk();
        // Saving what is there already, by the same person, changes nothing.
        $this->changeGroups($invitation, [$second->id])->assertOk();

        $changes = AuthAuditLog::query()->where('event', InvitationAudit::GROUPS_CHANGED)->orderBy('id')->get();
        $this->assertSame([$this->admin->id, $editor->id, $editor->id], $changes->pluck('acting_user_id')->all());
        $this->assertSame([[$first->id], [$first->id], [$second->id]], $changes->pluck('metadata.access_group_ids')->all());
        $this->assertSame([[], [$first->id], [$first->id]], $changes->pluck('metadata.previous_access_group_ids')->all());
        $this->assertStringNotContainsString('Synthetic', $changes->pluck('metadata')->toJson());
        $this->assertStringNotContainsString('person@example.test', $changes->pluck('metadata')->toJson());

        $person = $this->acceptAsNewPerson($link, 'person@example.test');
        $this->assertSame([$second->id], $this->groupsOf($person));
        $this->signedInAs($editor);
        $this->getJson('/api/admin/applications/invited-app/access/invitations')->assertOk()->assertJsonCount(0, 'pending')
            ->assertJsonPath('accepted.0.groups', [['id' => $second->id, 'name' => 'Synthetic Reviewers', 'reason' => null]]);
    }

    public function test_recently_accepted_invitations_are_limited_by_acceptance_time_then_id(): void
    {
        $this->freezeTime();
        $group = $this->group('Synthetic Staff', 'first-app');
        $ids = [];
        for ($i = 0; $i <= 20; $i++) {
            $email = "invitee{$i}@example.test";
            $ids[] = AccessInvitation::create([
                'application' => 'invited-app', 'email' => $email, 'email_normalized' => $email,
                'token_hash' => AccessInvitation::hashToken(Str::random(64)), 'inviter_credential_version' => 1,
                'access' => self::ROLES, 'access_group_ids' => [$group->id], 'expires_at' => now()->addDay(),
                'groups_outcome' => [['id' => $group->id, 'outcome' => 'joined']],
                // The first invitation issued was the last accepted.
                'accepted_at' => $i === 0 ? now() : now()->subMinute(),
            ])->id;
        }

        $this->signedInAs($this->admin);
        $response = $this->getJson('/api/admin/applications/invited-app/access/invitations')->assertOk();
        $this->assertSame([$ids[0], ...array_reverse(array_slice($ids, 2))], array_column($response->json('accepted'), 'id'));
    }

    public function test_groups_taken_off_a_pending_invitation_are_not_given(): void
    {
        $group = $this->group('Synthetic Staff', 'first-app');
        [$invitation, $link] = $this->invite('person@example.test', [$group->id]);
        $this->signedInAs($this->admin);
        $this->changeGroups($invitation, [])->assertOk()->assertJsonPath('pending.0.group_ids', []);

        $this->assertSame([], $this->groupsOf($this->acceptAsNewPerson($link, 'person@example.test')));
    }

    public function test_only_an_administrator_changes_groups_and_only_while_the_invitation_is_pending(): void
    {
        $group = $this->group('Synthetic Staff', 'first-app');
        [$invitation] = $this->invite('person@example.test', []);
        $manager = User::factory()->create(['user_role' => 'user']);
        $this->signedInAs($manager);
        $this->changeGroups($invitation, [$group->id])->assertForbidden();
        $this->getJson('/api/admin/applications/invited-app/access/invitations')->assertForbidden();
        try {
            app(InvitationGroups::class)->change($this->requestAs($manager), $manager, $invitation, [$group->id], $invitation->revision('groups'));
            $this->fail('The groups were changed.');
        } catch (HttpException $refusal) {
            $this->assertSame(403, $refusal->getStatusCode());
        }

        $this->signedInAs($this->admin);
        $this->putJson("/api/admin/applications/first-app/access/invitations/{$invitation->id}/groups", ['groups' => [$group->id], 'revision' => $invitation->revision('groups')])->assertNotFound();
        $this->changeGroups($invitation, [$group->id], str_repeat('0', 64))->assertUnprocessable()->assertJsonValidationErrors('invitation');
        $this->changeGroups($invitation, [$group->id + 1])->assertUnprocessable()->assertJsonValidationErrors('groups');
        foreach (['revoked_at' => now(), 'accepted_at' => now(), 'expires_at' => now()->subMinute()] as $column => $value) {
            $original = $invitation->fresh()->{$column};
            $invitation->forceFill([$column => $value])->save();
            $this->changeGroups($invitation, [$group->id])->assertUnprocessable()->assertJsonValidationErrors(['invitation' => 'Only a pending invitation can be changed.']);
            $invitation->forceFill([$column => $original])->save();
        }
        // A sign-up link is neither listed nor changed.
        $invitation->forceFill(['registration' => true])->save();
        $this->changeGroups($invitation, [$group->id])->assertNotFound();
        $this->getJson('/api/admin/applications/invited-app/access/invitations')->assertJsonCount(0, 'pending');

        $this->assertNull($invitation->fresh()->access_group_ids);
    }

    public function test_an_application_never_chooses_groups(): void
    {
        $group = $this->group('Synthetic Staff', 'first-app');
        $application = RegisteredApplication::query()->where('key', 'invited-app')->sole();

        // Even through the service, and even for an administrator the application names.
        $issued = app(AccessInvitationService::class)->create($this->requestAs($this->admin), $this->admin, $application, 'person@example.test',
            self::ROLES, new RequestingClient($this->clients['invited-app']), [$group->id]);

        $this->assertNull($issued->invitation->fresh()->access_group_ids);
    }

    /** @param list<int> $groupIds */
    private function changeGroups(AccessInvitation $invitation, array $groupIds, ?string $revision = null): TestResponse
    {
        return $this->putJson("/api/admin/applications/invited-app/access/invitations/{$invitation->id}/groups",
            ['groups' => $groupIds, 'revision' => $revision ?? $invitation->fresh()->revision('groups')]);
    }

    private function signedInAs(User $person): void
    {
        Auth::logout();
        $this->flushSession();
        $this->actingAs($person)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $person->credential_version]);
    }

    /** @param list<int> $groupIds @return array{AccessInvitation, string} the invitation and the path of its link */
    private function invite(string $email, array $groupIds, ?User $inviter = null): array
    {
        $inviter ??= $this->admin;
        $issued = app(AccessInvitationService::class)->create($this->requestAs($inviter), $inviter,
            RegisteredApplication::query()->where('key', 'invited-app')->sole(), $email, self::ROLES, groupIds: $groupIds);

        return [$issued->invitation, $this->lastLink()];
    }

    private function lastLink(): string
    {
        return (string) parse_url(Mail::sent(AccessInvitationMail::class)->last()->link, PHP_URL_PATH);
    }

    private function requestAs(User $person): Request
    {
        $request = Request::create('/synthetic', 'POST');
        $request->setLaravelSession(app('session')->driver('array'));
        $request->session()->put(EnsureCredentialVersion::SESSION_KEY, (int) $person->credential_version);

        return $request;
    }

    private function group(string $name, string $application): AccessGroup
    {
        return tap(AccessGroup::query()->create(['name' => $name]), fn (AccessGroup $group) => $this->allow($group, $application));
    }

    private function allow(AccessGroup $group, string $application): void
    {
        app(ApplicationAccessLists::class)->put(RegisteredApplication::query()->where('key', $application)->sole(),
            ApplicationAccessEntry::PRINCIPAL_GROUP, ApplicationAccessEntry::EFFECT_ALLOW, ApplicationAccessEntry::SOURCE_ADMINISTRATOR, groupId: (int) $group->id);
    }

    /** @return array<string, string> */
    private function newPerson(): array
    {
        return ['name' => 'Example Person', 'password' => 'a-new-password-example', 'password_confirmation' => 'a-new-password-example'];
    }

    private function acceptAsNewPerson(string $link, string $email): User
    {
        Auth::logout();
        $this->flushSession();
        $this->post($link.'/accept', $this->newPerson())->assertRedirect('/invitations/accepted');

        return User::query()->where('email', $email)->sole();
    }

    private function acceptAs(User $person, string $link): TestResponse
    {
        Auth::logout();
        $this->flushSession();

        return $this->actingAs($person)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $person->credential_version])->post($link.'/accept');
    }

    /** @return list<int> */
    private function groupsOf(User $person): array
    {
        return DB::table('access_group_members')->where('subject', $person->id)->orderBy('access_group_id')->pluck('access_group_id')->map(intval(...))->all();
    }

    /** @return array<string, bool> whether they can sign in to each application */
    private function access(User $person): array
    {
        $grants = app(OAuthClientGrantService::class);

        return collect($this->clients)->map(static fn (string $client): bool => $grants->allows((string) $person->id, $client))->sortKeys()->all();
    }
}
