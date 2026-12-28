<?php

namespace Tests\Feature;

use BWH\AuthManager\Mail\AccessInvitationMail;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\AccessLists\InviteCodes;
use BWH\AuthManager\Services\AccessLists\LegacyAccessUpgrade;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Laravel\Passport\ClientRepository;
use Tests\TestCase;

/** Invite codes: created by an administrator, redeemed signed in or through an emailed invitation. */
class ApplicationInviteCodeTest extends TestCase
{
    use RefreshDatabase;

    private const CODES = '/api/admin/applications/synthetic-app/access/codes';

    private User $admin;

    private PassportClient $client;

    private RegisteredApplication $application;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Mail::fake();
        config(['mail.default' => 'smtp']);
        $this->admin = User::factory()->create(['user_role' => 'admin']);
        $this->client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Synthetic Application', ['https://app.example.test/auth/callback']);
        $this->application = RegisteredApplication::query()->create(['key' => 'synthetic-app', 'name' => 'Synthetic Application', 'launch_url' => 'https://app.example.test', 'enabled' => true]);
        $this->application->clients()->attach($this->client->id);
        app(LegacyAccessUpgrade::class)->run();
        $this->application = $this->application->fresh();
    }

    public function test_an_administrator_creates_a_code_that_is_shown_once_and_stored_hashed(): void
    {
        $response = $this->actingAs($this->admin)->postJson(self::CODES, ['label' => 'Spring cohort', 'max_uses' => 3, 'payload' => ['season' => 'spring']])
            ->assertCreated()
            ->assertJsonPath('codes.0.label', 'Spring cohort')
            ->assertJsonPath('codes.0.uses', 0)
            ->assertJsonPath('codes.0.payload', ['season' => 'spring']);
        $plaintext = (string) $response->json('created_code');

        $this->assertMatchesRegularExpression('/^[A-HJKMNP-Z2-9]{4}-[A-HJKMNP-Z2-9]{4}-[A-HJKMNP-Z2-9]{4}$/', $plaintext);
        $code = ApplicationInviteCode::query()->sole();
        $this->assertSame(ApplicationInviteCode::hashCode(ApplicationInviteCode::normalize($plaintext)), $code->code_hash);
        $this->assertStringNotContainsString(str_replace('-', '', $plaintext), json_encode(DB::table('application_invite_codes')->get()));
        $this->assertNull($this->actingAs($this->admin)->getJson('/api/admin/applications/synthetic-app/access')->json('created_code'));
        $this->assertDatabaseHas('auth_audit_log', ['event' => InviteCodes::EVENT_CREATED, 'acting_user_id' => $this->admin->id]);
    }

    public function test_a_payload_that_would_be_returned_as_a_list_is_refused(): void
    {
        foreach ([[1], ['0' => 'a', '1' => 'b'], (object) ['0' => 'a']] as $payload) {
            $this->actingAs($this->admin)->postJson(self::CODES, ['max_uses' => 1, 'payload' => $payload])
                ->assertUnprocessable()->assertJsonValidationErrors(['payload' => 'The payload must be an object with named members.']);
        }
        $this->assertSame(0, ApplicationInviteCode::query()->count());
        // Other numbers as keys stay an object, and clients accept an empty payload.
        foreach ([(object) ['7' => 'a'], (object) [], null] as $payload) {
            $this->actingAs($this->admin)->postJson(self::CODES, ['max_uses' => 1, 'payload' => $payload])->assertCreated();
        }
    }

    public function test_chosen_codes_are_validated_and_unique(): void
    {
        $this->actingAs($this->admin)->postJson(self::CODES, ['code' => 'spring-2027', 'max_uses' => 5])->assertCreated()->assertJsonPath('created_code', 'spring-2027');
        $this->actingAs($this->admin)->postJson(self::CODES, ['code' => 'SPRING 2027', 'max_uses' => 5])->assertUnprocessable()->assertJsonValidationErrors('code');
        $this->actingAs($this->admin)->postJson(self::CODES, ['code' => 'abc', 'max_uses' => 5])->assertUnprocessable()->assertJsonValidationErrors('code');
        $this->actingAs($this->admin)->postJson(self::CODES, ['code' => 'café-2027', 'max_uses' => 5])->assertUnprocessable();
        $this->actingAs($this->admin)->postJson(self::CODES, ['max_uses' => 0])->assertUnprocessable();
        $this->actingAs($this->admin)->postJson(self::CODES, ['max_uses' => 1, 'payload' => ['blob' => str_repeat('x', InviteCodes::MAX_PAYLOAD_BYTES)]])->assertUnprocessable();
        $user = User::factory()->create(['user_role' => 'user']);
        $this->actingAs($user)->postJson(self::CODES, ['max_uses' => 1])->assertForbidden();
    }

    /**
     * The invite code page sits in the sign-in page's card, each label above its own
     * full-width field, with the shared primary button rather than a bare outline.
     */
    public function test_the_code_page_labels_each_field_above_it_in_the_sign_in_card(): void
    {
        $assertLaidOut = function (string $page, array $fields, string $state): void {
            $this->assertStringContainsString('data-test="invite-code-card"', $page, "{$state}: not in the card.");
            $this->assertStringNotContainsString('rounded border px-4 py-2', $page, "{$state}: a bare outline button.");
            $this->assertStringNotContainsString('<label class="block">', $page, "{$state}: an inline label.");
            foreach ($fields as $id) {
                $this->assertMatchesRegularExpression('/<label\b[^>]*for="'.$id.'"/', $page, "{$state}: no label points at {$id}.");
                $this->assertSame(1, preg_match('/<input\b[^>]*\bid="'.$id.'"[^>]*>/', $page, $input), "{$state}: no field {$id}.");
                $this->assertMatchesRegularExpression('/\bclass="[^"]*\bw-full\b/', $input[0], "{$state}: {$id} is not full width.");
            }
        };

        $assertLaidOut($this->get('/codes')->assertOk()->getContent(), ['invite-code', 'invite-code-email'], 'signed out');

        $person = User::factory()->create(['user_role' => 'user']);
        $assertLaidOut($this->actingAs($person)->get('/codes')->assertOk()->assertSee('Use code')->getContent(), ['invite-code'], 'signed in');
    }

    public function test_someone_signed_in_redeems_a_code_and_is_admitted_through_it(): void
    {
        $owner = User::factory()->create(['user_role' => 'user']);
        $plaintext = $this->code(['code' => 'WELCOME42', 'max_uses' => 2, 'owner' => $owner->id, 'payload' => ['cohort' => 7]]);
        $person = User::factory()->create(['user_role' => 'user']);

        $this->actingAs($person)->post('/codes', ['code' => 'welcome-42'])->assertRedirect('/codes')
            ->assertSessionHas('invite_code_result', fn (array $result): bool => $result['application'] === 'Synthetic Application' && $result['already'] === false);

        $this->assertTrue(DB::table('oauth_client_grants')->where('subject', $person->id)->where('oauth_client_id', $this->client->id)->exists());
        $code = ApplicationInviteCode::query()->sole();
        $this->assertSame(1, $code->uses);
        $this->assertDatabaseHas('application_access_entries', ['subject' => $person->id, 'source' => 'code', 'source_id' => (string) $code->id, 'effect' => 'allow']);
        $this->assertDatabaseHas('application_admissions', ['subject' => $person->id, 'source' => 'code', 'source_id' => (string) $code->id, 'invited_by' => $owner->id]);

        $this->assertDatabaseHas('application_invite_code_redemptions', ['application_invite_code_id' => $code->id, 'user_id' => $person->id]);

        // Again: nothing more is spent or recorded.
        $this->actingAs($person)->post('/codes', ['code' => $plaintext])->assertSessionHas('invite_code_result', fn (array $result): bool => $result['already'] === true && $result['redeemed'] === false);
        $this->assertSame(1, $code->fresh()->uses);
        $this->assertSame(1, DB::table('application_invite_code_redemptions')->count());
        $this->get('/codes')->assertOk()->assertSee('You can already sign in to Synthetic Application');

        $this->withBasicAuth((string) $this->client->id, (string) $this->client->plainSecret)
            ->getJson('/api/reconciliation/admissions?subject='.$person->providerSubject())
            ->assertOk()
            ->assertJsonPath('admissions.0.source', 'code')
            ->assertJsonPath('admissions.0.invited_by', $owner->providerSubject())
            ->assertJsonPath('admissions.0.payload', ['cohort' => 7]);
    }

    public function test_someone_not_signed_in_gets_an_invitation_and_the_code_is_spent_when_they_accept(): void
    {
        $this->code(['code' => 'JOINUS2027', 'max_uses' => 1]);

        $this->post('/codes', ['code' => 'joinus2027', 'email' => 'Newcomer@example.test'])->assertRedirect('/codes')
            ->assertSessionHas('invite_code_sent', fn (array $sent): bool => $sent['email'] === 'Newcomer@example.test');
        $invitation = AccessInvitation::query()->sole();
        $this->assertNotNull($invitation->invite_code_id);
        $this->assertFalse($invitation->link_handed_over);
        $this->assertNull($invitation->requesting_client_id);
        $this->assertSame(0, ApplicationInviteCode::query()->sole()->uses, 'Requesting spends nothing.');

        $link = null;
        Mail::assertSent(AccessInvitationMail::class, function (AccessInvitationMail $mail) use (&$link): bool {
            $link = $mail->link;

            return $mail->hasTo('Newcomer@example.test');
        });
        $path = (string) parse_url((string) $link, PHP_URL_PATH);
        $this->get($path)->assertOk()->assertSee('Create your account to accept');
        $this->post($path.'/accept', ['name' => 'Example Newcomer', 'password' => 'a-new-password-example', 'password_confirmation' => 'a-new-password-example'])
            ->assertRedirect('/invitations/accepted');

        $person = User::query()->where('email', 'Newcomer@example.test')->sole();
        $this->assertNotNull($person->email_verified_at, 'Opening the emailed link proved the address.');
        $this->assertSame(1, ApplicationInviteCode::query()->sole()->uses);
        $this->assertTrue(DB::table('oauth_client_grants')->where('subject', $person->id)->exists());
        $this->assertDatabaseHas('application_admissions', ['subject' => $person->id, 'source' => 'code', 'invited_by' => null]);
        $this->assertDatabaseHas('application_invite_code_redemptions', ['application_invite_code_id' => ApplicationInviteCode::query()->sole()->id, 'user_id' => $person->id]);
    }

    public function test_a_member_redeeming_a_code_with_a_payload_is_recorded_and_spends_a_use_but_not_one_without(): void
    {
        $member = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $member->id, (string) $this->client->id);
        $this->assertTrue(app(ApplicationAccessLists::class)->allows($member, $this->application->fresh()));
        $this->code(['code' => 'ADMITONLY1', 'max_uses' => 5]);
        $this->code(['code' => 'SEASON2028', 'max_uses' => 1, 'payload' => ['season' => 2028]]);

        $this->actingAs($member)->post('/codes', ['code' => 'ADMITONLY1'])
            ->assertSessionHas('invite_code_result', fn (array $result): bool => $result['already'] === true && $result['redeemed'] === false);
        $this->assertSame(0, ApplicationInviteCode::query()->where('hint', 'ADMI')->sole()->uses);

        $this->actingAs($member)->post('/codes', ['code' => 'SEASON2028'])
            ->assertSessionHas('invite_code_result', fn (array $result): bool => $result['redeemed'] === true);
        $this->get('/codes')->assertSee('Code redeemed. Open Synthetic Application');
        $season = ApplicationInviteCode::query()->where('hint', 'SEAS')->sole();
        $this->assertSame(1, $season->uses);
        $this->assertSame(1, DB::table('application_invite_code_redemptions')->where('user_id', $member->id)->count());

        // Used up now, but redeeming it again answers the same and spends nothing.
        $this->actingAs($member)->post('/codes', ['code' => 'SEASON2028'])->assertSessionHasNoErrors()
            ->assertSessionHas('invite_code_result', fn (array $result): bool => $result['redeemed'] === false);
        $other = User::factory()->create(['user_role' => 'user']);
        $this->actingAs($other)->post('/codes', ['code' => 'SEASON2028'])->assertSessionHasErrors('code');
    }

    public function test_an_application_reads_who_redeemed_its_own_codes_with_their_payloads(): void
    {
        $this->code(['code' => 'READBACK1', 'max_uses' => 5, 'payload' => ['season' => 3]]);
        $people = User::factory()->count(3)->create(['user_role' => 'user']);
        foreach ($people as $person) {
            $this->actingAs($person)->post('/codes', ['code' => 'READBACK1'])->assertSessionHasNoErrors();
            auth()->logout();
        }
        $other = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Other Application', ['https://other.example.test/auth/callback']);
        $otherApplication = RegisteredApplication::query()->create(['key' => 'other-app', 'name' => 'Other', 'launch_url' => 'https://other.example.test', 'enabled' => true]);
        $otherApplication->clients()->attach($other->id);
        app(LegacyAccessUpgrade::class)->run();

        $first = $this->withBasicAuth((string) $this->client->id, (string) $this->client->plainSecret)
            ->getJson('/api/reconciliation/code-redemptions?limit=2')
            ->assertOk()
            ->assertJsonPath('contract_version', 1)
            ->assertJsonPath('application', 'synthetic-app')
            ->assertJsonCount(2, 'redemptions')
            ->assertJsonPath('redemptions.0.subject', $people[0]->providerSubject())
            ->assertJsonPath('redemptions.0.payload', ['season' => 3]);
        $this->withBasicAuth((string) $this->client->id, (string) $this->client->plainSecret)
            ->getJson('/api/reconciliation/code-redemptions?limit=2&after='.$first->json('next_after'))
            ->assertOk()->assertJsonCount(1, 'redemptions')->assertJsonPath('next_after', null);
        $this->withBasicAuth((string) $this->client->id, (string) $this->client->plainSecret)
            ->getJson('/api/reconciliation/code-redemptions?subject='.$people[2]->providerSubject())
            ->assertOk()->assertJsonCount(1, 'redemptions')->assertJsonPath('redemptions.0.subject', $people[2]->providerSubject());
        $this->withBasicAuth((string) $this->client->id, (string) $this->client->plainSecret)
            ->getJson('/api/reconciliation/code-redemptions?subject=nobody')
            ->assertOk()->assertJsonCount(0, 'redemptions');

        $this->withBasicAuth((string) $other->id, (string) $other->plainSecret)
            ->getJson('/api/reconciliation/code-redemptions')
            ->assertOk()->assertJsonCount(0, 'redemptions');
    }

    public function test_a_used_up_code_admits_nobody_more_even_from_an_invitation_already_sent(): void
    {
        $this->code(['code' => 'ONEONLY1', 'max_uses' => 1]);
        $this->post('/codes', ['code' => 'ONEONLY1', 'email' => 'first@example.test'])->assertSessionHasNoErrors();
        $this->post('/codes', ['code' => 'ONEONLY1', 'email' => 'second@example.test'])->assertSessionHasNoErrors();
        $links = [];
        Mail::assertSent(AccessInvitationMail::class, function (AccessInvitationMail $mail) use (&$links): bool {
            $links[] = (string) parse_url($mail->link, PHP_URL_PATH);

            return true;
        });
        $this->assertCount(2, $links);

        $this->post($links[0].'/accept', ['name' => 'First', 'password' => 'a-new-password-example', 'password_confirmation' => 'a-new-password-example'])->assertRedirect('/invitations/accepted');
        auth()->logout();
        $this->post($links[1].'/accept', ['name' => 'Second', 'password' => 'a-new-password-example', 'password_confirmation' => 'a-new-password-example'])
            ->assertSessionHas('invitation_error');

        $this->assertFalse(User::query()->where('email', 'second@example.test')->exists(), 'Nothing is created when the code is spent.');
        $this->assertSame(1, ApplicationInviteCode::query()->sole()->uses);
        // And the code is now refused outright.
        $this->post('/codes', ['code' => 'ONEONLY1', 'email' => 'third@example.test'])->assertSessionHasErrors('code');
    }

    public function test_unknown_revoked_and_expired_codes_get_one_answer(): void
    {
        $this->code(['code' => 'REVOKEME', 'max_uses' => 5]);
        $this->code(['code' => 'SHORTLIVED', 'max_uses' => 5, 'expires_at' => now()->addHour()->toIso8601String()]);
        $revoked = ApplicationInviteCode::query()->where('hint', 'REVO')->sole();
        $this->actingAs($this->admin)->deleteJson(self::CODES.'/'.$revoked->id)->assertOk()->assertJsonPath('codes.1.unavailable', 'revoked');
        $this->travel(2)->hours();
        auth()->logout();

        $messages = [];
        foreach (['NOSUCHCODE', 'REVOKEME', 'SHORTLIVED', '!!'] as $attempt) {
            $messages[] = $this->post('/codes', ['code' => $attempt, 'email' => 'someone@example.test'])->assertSessionHasErrors('code')->getSession()->get('errors')->first('code');
            $this->travel(1)->minutes();
        }
        $this->assertCount(1, array_unique($messages));
        $this->assertSame(0, AccessInvitation::query()->count());
        $this->assertDatabaseHas('auth_audit_log', ['event' => InviteCodes::EVENT_REJECTED, 'succeeded' => false]);
    }

    public function test_a_denied_person_cannot_redeem_and_learns_nothing_more(): void
    {
        $this->code(['code' => 'DENIEDTRY', 'max_uses' => 5]);
        $person = User::factory()->create(['user_role' => 'user']);
        $this->actingAs($this->admin)->putJson('/api/admin/applications/synthetic-app/access/entries', ['principal' => 'person', 'subject' => $person->id, 'effect' => 'deny'])->assertOk();

        $this->actingAs($person)->post('/codes', ['code' => 'DENIEDTRY'])->assertSessionHasErrors('code');

        $this->assertSame(0, ApplicationInviteCode::query()->sole()->uses);
        $this->assertDatabaseHas('application_access_entries', ['subject' => $person->id, 'effect' => 'deny']);
        $this->assertDatabaseHas('auth_audit_log', ['event' => InviteCodes::EVENT_REJECTED, 'user_id' => $person->id, 'succeeded' => false]);
    }

    public function test_an_owners_code_stops_working_when_the_owner_may_no_longer_invite(): void
    {
        $owner = User::factory()->create(['user_role' => 'user']);
        $this->actingAs($this->admin)->putJson('/api/admin/applications/synthetic-app/access/entries', ['principal' => 'person', 'subject' => $owner->id, 'effect' => 'allow'])->assertOk();
        $this->actingAs($this->admin)->putJson('/api/admin/applications/synthetic-app/access/entries', ['verb' => 'invite', 'principal' => 'person', 'subject' => $owner->id, 'effect' => 'allow'])->assertOk();
        $this->code(['code' => 'OWNERCODE', 'max_uses' => 5, 'owner' => $owner->id]);
        $person = User::factory()->create(['user_role' => 'user']);

        $this->actingAs($this->admin)->putJson('/api/admin/applications/synthetic-app/access/entries', ['verb' => 'invite', 'principal' => 'person', 'subject' => $owner->id, 'effect' => 'deny'])->assertOk();
        $this->actingAs($person)->post('/codes', ['code' => 'OWNERCODE'])->assertSessionHasErrors('code');

        $this->actingAs($this->admin)->putJson('/api/admin/applications/synthetic-app/access/entries', ['verb' => 'invite', 'principal' => 'person', 'subject' => $owner->id, 'effect' => 'allow'])->assertOk();
        $this->actingAs($person)->post('/codes', ['code' => 'OWNERCODE'])->assertSessionHasNoErrors();
    }

    public function test_entering_codes_is_throttled_per_address(): void
    {
        for ($i = 0; $i < 5; $i++) {
            $this->post('/codes', ['code' => 'GUESS'.$i.'XYZ', 'email' => 'someone@example.test'])->assertSessionHasErrors('code');
        }

        $this->post('/codes', ['code' => 'GUESS9XYZ', 'email' => 'someone@example.test'])->assertTooManyRequests();
    }

    public function test_a_generated_code_is_a_link_for_a_room_of_guests_and_a_chosen_one_is_not(): void
    {
        $shared = $this->code(['max_uses' => 30, 'payload' => ['event' => 'synthetic-7']]);
        $this->code(['code' => 'CHOSENCODE22', 'max_uses' => 30]);

        $this->get('/codes?code='.$shared)->assertOk()->assertSee('Join Synthetic Application')->assertDontSee('id="invite-code"', false);
        $this->get('/codes?code=CHOSENCODE22')->assertOk()->assertDontSee('Synthetic Application')->assertSee('id="invite-code"', false);
        $this->get('/codes/sign-in?code='.$shared)->assertSessionHas('url.intended');
        for ($i = 0; $i < 25; $i++) {
            $this->post('/codes', ['code' => $shared, 'email' => "guest{$i}@example.test"])->assertRedirect(route('auth-manager.invite-codes.show', ['code' => $shared]))->assertSessionHasNoErrors();
        }
        Mail::assertSent(AccessInvitationMail::class, 25);

        for ($i = 0; $i < 5; $i++) {
            $this->post('/codes', ['code' => 'CHOSENCODE22', 'email' => "other{$i}@example.test"])->assertSessionHasNoErrors();
        }
        $this->post('/codes', ['code' => 'CHOSENCODE22', 'email' => 'last@example.test'])->assertTooManyRequests();
    }

    public function test_a_shared_link_that_is_over_says_so_and_falls_back_to_the_tighter_limit(): void
    {
        $shared = $this->code(['max_uses' => 1]);
        ApplicationInviteCode::query()->update(['revoked_at' => now()]);

        $this->get('/codes?code='.$shared)->assertOk()->assertSee('can no longer be used')->assertDontSee('Synthetic Application');
        for ($i = 0; $i < 5; $i++) {
            $this->post('/codes', ['code' => $shared, 'email' => 'guest@example.test'])->assertSessionHasErrors('code');
        }
        $this->post('/codes', ['code' => $shared, 'email' => 'guest@example.test'])->assertTooManyRequests();
    }

    public function test_the_tries_a_link_allows_follow_how_many_it_is_for(): void
    {
        $tries = static fn (int $uses): int => (new ApplicationInviteCode)->forceFill(['max_uses' => $uses])->triesPerDay();

        $this->assertSame([20, 20, 21, 450, 1500, 1500], array_map($tries, [1, 6, 7, 150, 500, InviteCodes::MAX_USES]));
    }

    public function test_an_archive_from_before_generated_codes_were_recorded_still_reads(): void
    {
        $this->code(['max_uses' => 2]);
        $payload = app(DirectoryTransfer::class)->snapshot();
        $this->assertSame(base64_encode('1'), $payload['tables']['application_invite_codes'][0]['generated']);
        unset($payload['tables']['application_invite_codes'][0]['generated']);
        $bytes = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

        $read = DirectoryArchive::decode(json_encode(['format' => DirectoryArchive::FORMAT, 'version' => 11, 'sha256' => hash('sha256', $bytes), 'payload' => base64_encode($bytes)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES))['payload'];

        $row = $read['tables']['application_invite_codes'][0];
        $this->assertSame(DirectoryTransfer::COLUMNS['application_invite_codes'], array_keys($row));
        $this->assertSame(base64_encode('0'), $row['generated']);
    }

    public function test_a_directory_copy_carries_codes_and_the_invitations_they_minted(): void
    {
        $this->code(['code' => 'COPYTHIS1', 'max_uses' => 2, 'payload' => ['k' => 'v']]);
        $this->post('/codes', ['code' => 'COPYTHIS1', 'email' => 'copied@example.test'])->assertSessionHasNoErrors();
        $redeemer = User::factory()->create(['user_role' => 'user']);
        $this->actingAs($redeemer)->post('/codes', ['code' => 'COPYTHIS1'])->assertSessionHasNoErrors();
        config(['app.url' => 'https://id.example.test', 'bherila-auth.passkeys.rp_id' => 'example.test']);

        $snapshot = app(DirectoryTransfer::class)->snapshot();

        $codes = array_map(DirectoryArchive::unpackRow(...), $snapshot['tables']['application_invite_codes']);
        $this->assertSame(['COPY'], array_column($codes, 'hint'));
        $redemptions = array_map(DirectoryArchive::unpackRow(...), $snapshot['tables']['application_invite_code_redemptions']);
        $this->assertSame([(string) $redeemer->id], array_map('strval', array_column($redemptions, 'user_id')));
        $invitations = array_map(DirectoryArchive::unpackRow(...), $snapshot['tables']['access_invitations']);
        $this->assertSame([(string) $codes[0]['id']], array_map('strval', array_column($invitations, 'invite_code_id')));
        $this->expectExceptionMessage('The target directory is not fresh');
        app(DirectoryTransfer::class)->import('synthetic', $snapshot, false);
    }

    /** @param array<string, mixed> $body */
    private function code(array $body): string
    {
        $plaintext = (string) $this->actingAs($this->admin)->postJson(self::CODES, $body)->assertCreated()->json('created_code');
        auth()->logout();

        return $plaintext;
    }
}
