<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\OAuth\DelegatedAccess\DatabaseNonceStore;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Mail\AccessInvitationMail;
use BWH\AuthManager\Mail\InvitationCodeMail;
use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationInviteAllowance;
use BWH\AuthManager\Models\InvitationAcceptanceCode;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\OAuth\ApplicationInvitationScopeRepository;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\AccessLists\LegacyAccessUpgrade;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use BWH\AuthManager\Services\Invitations\InvitationAddressVerification;
use BWH\AuthManager\Services\Invitations\InvitationAudit;
use BWH\AuthManager\Services\Invitations\InvitationUnavailable;
use BWH\AuthManager\Support\ApplicationInvitationKeys;
use BWH\AuthManager\Support\ApplicationInvitations;
use Illuminate\Cache\RateLimiter as CacheRateLimiter;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Once;
use Illuminate\Support\Str;
use Illuminate\Support\Testing\Fakes\MailFake;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Bridge\Client as BridgeClient;
use Laravel\Passport\Bridge\Scope;
use Laravel\Passport\Passport;
use Mockery;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Tests\Fixtures\SignsApplicationRequests;
use Tests\Fixtures\UsesDurableNonces;
use Tests\TestCase;

/**
 * Admission invitations an application requests for itself: who may call, what the caller learns,
 * isolation between applications and paths, rate limits, and what acceptance gives.
 */
class ApplicationInvitationTest extends TestCase
{
    use RefreshDatabase;
    use SignsApplicationRequests;
    use UsesDurableNonces;

    private const ISSUER = 'https://identity.example.test';

    private User $actor;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        $this->setUpNonceStore();

        $keyEntries = $this->setUpApplicationClients(['example-app' => 'Example Application', 'other-app' => 'Other Application']);

        config([
            'auth-manager.issuer' => self::ISSUER,
            'application-invitations.applications' => ['example-app', 'other-app'],
            'application-invitations.keys_environment' => implode(',', $keyEntries),
            'application-invitations.nonce_connection' => 'delegated_nonce_test',
            'application-invitations.per_application_per_hour' => 100,
            'application-invitations.per_actor_per_hour' => 20,
            // The provider's own invitations stay off: an application's path does not need them.
            'delegated-access.invitations' => ['enabled' => false, 'expires_after_days' => 7, 'per_inviter_per_hour' => 20, 'per_recipient_per_day' => 5],
            'mail.default' => 'smtp',
        ]);
        Mail::fake();
        Http::preventStrayRequests();

        $this->actor = User::factory()->create(['name' => 'Example Manager', 'email' => 'manager@example.test', 'user_role' => 'user']);
        $this->grant($this->actor, 'example-app');
        $this->grant($this->actor, 'other-app');
    }

    protected function tearDown(): void
    {
        $this->tearDownApplicationClients();
        $this->tearDownNonceStore();
        parent::tearDown();
    }

    public function test_the_flag_is_off_for_every_application_unless_listed(): void
    {
        $defaults = require config_path('application-invitations.php');
        $this->assertSame([], $defaults['applications']);
        // Unset or empty (as .env.example leaves it): no keys either way.
        $this->assertSame([], ApplicationInvitationKeys::parse($defaults['keys_environment']));

        config(['application-invitations.applications' => []]);
        $this->create('person@example.test')->assertForbidden()->assertJsonPath('error', 'application_not_enabled');
        config(['application-invitations.applications' => ['other-app']]);
        $this->create('person@example.test')->assertForbidden()->assertJsonPath('error', 'application_not_enabled');

        $this->assertSame(0, AccessInvitation::query()->count());
        Mail::assertNothingSent();
    }

    public function test_an_enabled_application_creates_an_admission_invitation_and_gets_its_link(): void
    {
        $response = $this->create('Person@Example.test')->assertCreated()
            ->assertHeader('Cache-Control', 'no-store, private');
        $this->assertSame(['id', 'status', 'expires_at', 'link', 'email_sent'], array_keys($response->json('invitation')));
        $response->assertJsonPath('invitation.status', 'pending')->assertJsonPath('invitation.email_sent', true);
        $this->assertMatchesRegularExpression('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $response->json('invitation.expires_at'));
        $this->assertMatchesRegularExpression('#/invitations/'.AccessInvitationService::TOKEN_PATTERN.'$#', $response->json('invitation.link'));

        $invitation = AccessInvitation::query()->sole();
        $this->assertSame($response->json('invitation.id'), $invitation->id);
        $this->assertSame('example-app', $invitation->application);
        $this->assertSame($this->clients['example-app']->id, $invitation->requesting_client_id);
        $this->assertSame(['application_admin' => false, 'workspaces' => []], $invitation->access);
        $this->assertSame($this->actor->id, $invitation->inviter_id);
        $this->assertTrue(now()->addDays(7)->diffInMinutes($invitation->expires_at, true) < 2);
        // The link went to the application as well as the address: opening it proves nothing.
        $this->assertTrue($invitation->link_handed_over);
        Mail::assertSent(AccessInvitationMail::class, fn (AccessInvitationMail $mail): bool => $mail->hasTo('Person@Example.test')
            && $mail->link === $response->json('invitation.link') && $mail->applicationName === 'Example Application');

        $created = AuthAuditLog::query()->where('event', InvitationAudit::CREATED)->sole();
        $this->assertSame($this->actor->id, $created->acting_user_id);
        $this->assertSame('application', $created->metadata['via']);
        $this->assertSame($this->clients['example-app']->id, $created->metadata['oauth_client_id']);
        $this->assertSame((string) $this->actor->id, $created->metadata['actor_subject']);
        $this->assertSame(0, $created->metadata['workspace_count']);
        $this->assertStringNotContainsString('example.test', json_encode($created->metadata));
    }

    public function test_the_invitation_includes_a_reusable_address_for_this_application_in_both_formats(): void
    {
        $this->create('guest@example.test')->assertCreated();
        $mail = Mail::sent(AccessInvitationMail::class)->sole();
        $mail->assertSeeInHtml('href="https://example-app.example.test"', false);
        $mail->assertSeeInText('https://example-app.example.test');
        $mail->assertSeeInHtml($mail->link);
        $mail->assertSeeInText($mail->link);
        $mail->assertDontSeeInHtml('other-app.example.test');
        $mail->assertDontSeeInText('manager@example.test');
    }

    public function test_the_scheme_is_case_insensitive_and_the_launch_path_retains_its_case(): void
    {
        $address = 'HtTpS://app.example.test/SignIn';
        $mail = new AccessInvitationMail('Example', 'https://identity.example.test/invitations/example', 7, launchUrl: $address);
        $mail->assertSeeInHtml('href="'.$address.'"', false);
        $mail->assertSeeInText($address);
    }

    public function test_an_invalid_or_private_launch_address_is_omitted_without_losing_the_invitation(): void
    {
        foreach (['http://example.test', 'https://example.test/login?code=private', 'https://user@example.test/'] as $address) {
            $link = 'https://identity.example.test/invitations/example';
            $mail = new AccessInvitationMail('Example', $link, 7, launchUrl: $address);
            $mail->assertDontSeeInHtml($address);
            $mail->assertDontSeeInText($address);
            $mail->assertSeeInText($link);
        }
    }

    public function test_an_application_reads_and_is_held_to_the_actors_invite_authority(): void
    {
        $this->send('/api/application-invitations/authority', '{}')->assertOk()
            ->assertJsonPath('authority', ['in_force' => false, 'allowed' => true, 'error' => null, 'allowance' => null]);
        $this->send('/api/application-invitations/authority', '{"email":"x@example.test"}')->assertUnprocessable();

        $application = RegisteredApplication::query()->where('key', 'example-app')->sole();
        app(LegacyAccessUpgrade::class)->run();
        $application = $application->fresh();
        app(ApplicationAccessLists::class)->put($application, ApplicationAccessEntry::PRINCIPAL_ALL_USERS, ApplicationAccessEntry::EFFECT_ALLOW,
            ApplicationAccessEntry::SOURCE_ADMINISTRATOR, verb: ApplicationAccessEntry::VERB_INVITE);
        ApplicationInviteAllowance::query()->create(['registered_application_id' => $application->id, 'subject' => $this->actor->id, 'remaining' => 1,
            'expires_at' => '2030-01-02 03:04:05']);

        $this->send('/api/application-invitations/authority', '{}')->assertOk()
            ->assertJsonPath('authority', ['in_force' => true, 'allowed' => true, 'error' => null, 'allowance' => ['remaining' => 1, 'expires_at' => '2030-01-02T03:04:05Z']]);
        $this->create('first@example.test')->assertCreated();
        $this->create('second@example.test')->assertForbidden()->assertJsonPath('error', 'invite_allowance_spent');
        $this->send('/api/application-invitations/authority', '{}')->assertOk()
            ->assertJsonPath('authority.allowed', false)
            ->assertJsonPath('authority.error', 'invite_allowance_spent')
            ->assertJsonPath('authority.allowance.remaining', 0);
        $this->assertSame(1, AccessInvitation::query()->count());
    }

    public function test_the_answer_is_the_same_whether_or_not_the_address_has_an_account(): void
    {
        User::factory()->create(['email' => 'existing@example.test']);
        $existing = $this->create('existing@example.test')->assertCreated()->json('invitation');
        $unknown = $this->create('nobody@example.test')->assertCreated()->json('invitation');

        $shape = fn (array $invitation): array => ['keys' => array_keys($invitation), 'status' => $invitation['status'], 'email_sent' => $invitation['email_sent']];
        $this->assertSame($shape($existing), $shape($unknown));
        Mail::assertSent(AccessInvitationMail::class, 2);
    }

    public function test_the_access_token_must_be_a_client_credentials_token_with_the_dedicated_scope(): void
    {
        $this->create('person@example.test', token: '')->assertUnauthorized()->assertJsonPath('error', 'invalid_token');
        $this->create('person@example.test', token: 'not-a-token')->assertUnauthorized()->assertJsonPath('error', 'invalid_token');

        $unscoped = $this->issueToken('example-app', scope: '');
        $this->create('person@example.test', token: $unscoped)->assertForbidden()->assertJsonPath('error', 'insufficient_scope');

        // A person's token: the stored token names someone.
        $token = $this->issueToken('example-app');
        DB::table('oauth_access_tokens')->update(['user_id' => $this->actor->id]);
        $this->create('person@example.test', token: $token)->assertUnauthorized()->assertJsonPath('error', 'invalid_token');

        // A client without the client credentials grant gets no token at all.
        $this->clients['example-app']->forceFill(['grant_types' => ['authorization_code']])->save();
        Once::flush(); // Passport memoizes client lookups for the life of the test's application.
        $this->post('/oauth/token', ['grant_type' => 'client_credentials', 'client_id' => $this->clients['example-app']->id,
            'client_secret' => 'example-app-secret', 'scope' => ApplicationInvitations::SCOPE])->assertStatus(400)->assertJsonPath('error', 'unauthorized_client');

        $this->assertSame(0, AccessInvitation::query()->count());
    }

    public function test_the_scope_is_never_offered_outside_a_client_credentials_token(): void
    {
        $repository = app(ApplicationInvitationScopeRepository::class);
        $this->assertNull($repository->getScopeEntityByIdentifier(ApplicationInvitations::SCOPE));
        $this->assertNotNull($repository->getScopeEntityByIdentifier('identity:read'));

        $client = new BridgeClient($this->clients['example-app']->id, 'Example', [], true, null, ['authorization_code', 'client_credentials']);
        $scopes = [new Scope(ApplicationInvitations::SCOPE), new Scope('identity:read')];
        $ids = fn (array $finalized): array => array_map(fn ($scope): string => $scope->getIdentifier(), $finalized);
        $this->assertSame(['identity:read'], $ids($repository->finalizeScopes($scopes, 'authorization_code', $client, (string) $this->actor->id)));
        $this->assertSame(['identity:read'], $ids($repository->finalizeScopes($scopes, 'refresh_token', $client, (string) $this->actor->id)));
        $this->assertSame([ApplicationInvitations::SCOPE, 'identity:read'], $ids($repository->finalizeScopes($scopes, 'client_credentials', $client)));
        // Never advertised or offered to people: it is not in the profile's catalog.
        $this->assertArrayNotHasKey(ApplicationInvitations::SCOPE, (array) config('bherila-auth.oauth_server.scopes'));
    }

    public function test_the_calling_client_must_be_an_enabled_registrations_confidential_sign_in_client_with_a_key(): void
    {
        $token = $this->token('example-app');
        RegisteredApplication::query()->where('key', 'example-app')->update(['enabled' => false]);
        $this->create('person@example.test', token: $token)->assertForbidden()->assertJsonPath('error', 'application_not_enabled');
        RegisteredApplication::query()->where('key', 'example-app')->update(['enabled' => true]);

        config(['application-invitations.keys_environment' => 'other-app|other-app-v1|'.$this->publicKeyPaths['other-app']]);
        $this->create('person@example.test', token: $token)->assertForbidden()->assertJsonPath('error', 'application_not_enabled');

        config(['application-invitations.keys_environment' => 'example-app|v1|relative/path.pem']);
        $this->create('person@example.test', token: $token)->assertStatus(503)->assertJsonPath('error', 'invalid_configuration');

        // A client of no registration.
        $stray = PassportClient::create(['id' => (string) Str::uuid(), 'name' => 'Stray', 'secret' => 'stray-secret',
            'grant_types' => ['authorization_code', 'client_credentials'], 'redirect_uris' => ['https://stray.example.test/callback'], 'revoked' => false]);
        $this->clients['stray'] = $stray;
        $this->privateKeys['stray'] = $this->privateKeys['example-app'];
        config(['application-invitations.keys_environment' => 'example-app|example-app-v1|'.$this->publicKeyPaths['example-app']]);
        $this->create('person@example.test', application: 'stray', keyId: 'example-app-v1')->assertForbidden()->assertJsonPath('error', 'application_not_enabled');

        $this->assertSame(0, AccessInvitation::query()->count());
    }

    public function test_the_actor_assertion_must_be_the_applications_own_for_this_exact_request(): void
    {
        $body = json_encode(['email' => 'person@example.test']);
        $url = self::ISSUER.'/api/application-invitations';
        $refusals = [
            'missing' => null,
            'signed with another application\'s key' => $this->assertion(['body' => $body, 'key' => $this->privateKeys['other-app']]),
            'issued by another client' => $this->assertion(['body' => $body, 'iss' => $this->clients['other-app']->id]),
            'for another endpoint' => $this->assertion(['body' => $body, 'aud' => $url.'/1/revoke']),
            'for another body' => $this->assertion(['body' => json_encode(['email' => 'someone@example.test'])]),
            'the provider\'s own kind' => $this->assertion(['body' => $body, 'typ' => 'application-access+jwt']),
            'unknown key id' => $this->assertion(['body' => $body, 'kid' => 'unknown-v1']),
            'expired' => $this->assertion(['body' => $body, 'iat' => time() - 120, 'exp' => time() - 60]),
            'living too long' => $this->assertion(['body' => $body, 'exp' => time() + 120]),
            'non-canonical subject' => $this->assertion(['body' => $body, 'sub' => '0'.$this->actor->id]),
            'extra claim' => $this->assertion(['body' => $body, 'extra' => ['roles' => ['admin']]]),
        ];
        foreach ($refusals as $case => $assertion) {
            $this->send('/api/application-invitations', $body, assertion: $assertion ?? '')
                ->assertUnauthorized()->assertJsonPath('error', 'invalid_actor_assertion');
        }

        $assertion = $this->assertion(['body' => $body]);
        $this->send('/api/application-invitations', $body, assertion: $assertion)->assertCreated();
        $this->send('/api/application-invitations', $body, assertion: $assertion)
            ->assertUnauthorized()->assertJsonPath('error', 'replayed_actor_assertion');
        $this->assertSame(1, AccessInvitation::query()->count());
    }

    public function test_the_actor_is_named_by_their_subject_which_need_not_be_numeric(): void
    {
        $opaque = User::factory()->create(['name' => 'Opaque Manager', 'email' => 'opaque-manager@example.test', 'user_role' => 'user', 'subject' => '01JSYNTHETICACTORBBBBBBBBB']);
        $this->grant($opaque, 'example-app');

        // The row id is not this person's subject.
        $this->create('person@example.test', actor: (string) $opaque->id)->assertForbidden()->assertJsonPath('error', 'actor_not_eligible');
        $this->create('person@example.test', actor: '01JSYNTHETICACTORBBBBBBBBB')->assertCreated();
        $this->assertSame($opaque->id, AccessInvitation::query()->sole()->inviter_id);
    }

    public function test_used_assertion_ids_need_durable_storage(): void
    {
        // The default test connection is in-memory and inside the test's transaction.
        config(['application-invitations.nonce_connection' => null]);
        $this->create('person@example.test')->assertStatus(503)->assertJsonPath('error', 'replay_storage_unavailable');
        $this->assertSame(0, AccessInvitation::query()->count());
    }

    public function test_the_nonce_table_is_created_on_the_configured_connection_and_kept_on_rollback(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'synthetic-nonce-migration-');
        config(['database.connections.nonce_migration_test' => ['driver' => 'sqlite', 'database' => $path, 'prefix' => ''],
            'application-invitations.nonce_connection' => 'nonce_migration_test']);
        try {
            $migration = require database_path('migrations/2026_10_12_000100_create_delegated_nonces_table.php');
            $migration->up();
            $migration->up();
            $this->assertTrue(Schema::connection('nonce_migration_test')->hasTable(DatabaseNonceStore::TABLE));
            $this->assertTrue((new DatabaseNonceStore(DB::connection('nonce_migration_test')))->consume(str_repeat('a', 64), 60));

            // Rolling back never drops replay history, here or on a table that predates the migration.
            $migration->down();
            $this->assertTrue(Schema::connection('nonce_migration_test')->hasTable(DatabaseNonceStore::TABLE));
            $this->assertFalse((new DatabaseNonceStore(DB::connection('nonce_migration_test')))->consume(str_repeat('a', 64), 60));
        } finally {
            DB::purge('nonce_migration_test');
            @unlink($path);
        }
    }

    public function test_the_actor_must_be_an_active_account_with_a_grant_to_the_calling_client(): void
    {
        $ungranted = User::factory()->create(['email' => 'ungranted@example.test']);
        $this->create('person@example.test', actor: $ungranted)->assertForbidden()->assertJsonPath('error', 'actor_not_eligible');
        $this->create('person@example.test', actor: (string) (User::query()->max('id') + 100))->assertForbidden()->assertJsonPath('error', 'actor_not_eligible');

        $disabled = User::factory()->create(['email' => 'disabled@example.test', 'disabled_at' => now()]);
        $this->grant($disabled, 'example-app');
        $this->create('person@example.test', actor: $disabled)->assertForbidden()->assertJsonPath('error', 'actor_not_eligible');

        // A grant to another application's client does not do.
        $elsewhere = User::factory()->create(['email' => 'elsewhere@example.test']);
        $this->grant($elsewhere, 'other-app');
        $this->create('person@example.test', actor: $elsewhere)->assertForbidden()->assertJsonPath('error', 'actor_not_eligible');

        $this->assertSame(0, AccessInvitation::query()->count());
    }

    public function test_the_body_is_an_email_and_nothing_else(): void
    {
        $this->send('/api/application-invitations', json_encode(['email' => 'person@example.test', 'roles' => ['admin']]))
            ->assertStatus(422)->assertJsonPath('error', 'invalid_request')->assertJsonStructure(['errors' => ['roles']]);
        $this->send('/api/application-invitations', json_encode(['email' => 'not an address']))
            ->assertStatus(422)->assertJsonPath('error', 'invalid_request')->assertJsonStructure(['errors' => ['email']]);
        $this->send('/api/application-invitations', json_encode(['person@example.test']))->assertStatus(422);
        $this->send('/api/application-invitations', 'email=person@example.test')->assertStatus(422);

        $this->assertSame(0, AccessInvitation::query()->count());
    }

    public function test_invitations_need_a_delivering_mailer(): void
    {
        config(['mail.default' => 'log']);
        $this->create('person@example.test')->assertStatus(503)->assertJsonPath('error', 'mail_unavailable');
        $this->assertSame(0, AccessInvitation::query()->count());
    }

    public function test_a_new_invitation_supersedes_the_applications_earlier_one_but_not_another_paths(): void
    {
        $fromPages = $this->pagesInvitation('person@example.test');
        $first = $this->create('person@example.test')->json('invitation');
        $second = $this->create('PERSON@example.test')->json('invitation');

        $this->assertSame(AccessInvitation::STATUS_REVOKED, AccessInvitation::query()->find($first['id'])->status());
        $this->assertSame(AccessInvitation::STATUS_PENDING, AccessInvitation::query()->find($second['id'])->status());
        $this->assertSame(AccessInvitation::STATUS_PENDING, $fromPages->fresh()->status());
        $superseded = AuthAuditLog::query()->where('event', InvitationAudit::REVOKED)->sole();
        $this->assertSame('superseded', $superseded->metadata['reason']);
        $this->assertSame($first['id'], $superseded->metadata['invitation_id']);

        // Another application's request supersedes nothing here.
        $this->create('person@example.test', application: 'other-app')->assertCreated();
        $this->assertSame(AccessInvitation::STATUS_PENDING, AccessInvitation::query()->find($second['id'])->status());

        $this->get($this->path($first['link']))->assertNotFound();
    }

    public function test_resend_replaces_the_token_and_the_old_link_stops_working(): void
    {
        $created = $this->create('person@example.test')->json('invitation');
        $this->travel(2)->days();
        $resent = $this->action($created['id'], 'resend')->assertOk()->json('invitation');

        $this->assertSame($created['id'], $resent['id']);
        $this->assertNotSame($created['link'], $resent['link']);
        $this->assertTrue(now()->addDays(7)->diffInMinutes(AccessInvitation::query()->find($created['id'])->expires_at, true) < 2);
        $this->get($this->path($created['link']))->assertNotFound();
        $this->get($this->path($resent['link']))->assertOk();
        Mail::assertSent(AccessInvitationMail::class, 2);
        $audit = AuthAuditLog::query()->where('event', InvitationAudit::RESENT)->sole();
        $this->assertSame($this->clients['example-app']->id, $audit->metadata['oauth_client_id']);

        $this->action($created['id'], 'revoke')->assertOk();
        $this->action($created['id'], 'resend')->assertStatus(409)->assertJsonPath('error', 'invitation_not_pending');
    }

    public function test_an_application_reads_its_invitation_and_the_delivery_of_its_newest_email(): void
    {
        $created = $this->create('person@example.test')->assertCreated()->json('invitation');

        // Nothing recorded yet (the fake mailer has no transport to report a Message-ID).
        $this->action($created['id'], 'status')->assertOk()->assertHeader('Cache-Control', 'no-store, private')
            ->assertExactJson(['invitation' => ['id' => $created['id'], 'status' => 'pending', 'expires_at' => $created['expires_at'], 'accepted_by' => null, 'delivery' => null]]);

        $this->travelTo('2026-11-02 03:04:05');
        $this->mail($created['id'], ['state' => OutboundMailMessage::STATE_DELIVERED]);
        $this->travelBack();
        $this->action($created['id'], 'status')->assertOk()->assertJsonPath('invitation.delivery',
            ['state' => 'delivered', 'bounce_type' => null, 'at' => '2026-11-02T03:04:05Z']);

        // A later email to the same invitation is its state now. The bounce's free-form text, which can
        // name the mailbox without an `@`, is never passed on.
        $this->travelTo('2026-11-03 04:05:06');
        $this->mail($created['id'], ['state' => OutboundMailMessage::STATE_BOUNCED, 'bounce_type' => OutboundMailMessage::BOUNCE_HARD,
            'bounce_reason' => '550 No such user: person on domain example.test']);
        $this->travelBack();
        $response = $this->action($created['id'], 'status')->assertOk();
        $this->assertSame(['id', 'status', 'expires_at', 'accepted_by', 'delivery'], array_keys($response->json('invitation')));
        $response->assertJsonPath('invitation.delivery', ['state' => 'bounced', 'bounce_type' => 'hard', 'at' => '2026-11-03T04:05:06Z']);
        foreach (['recipient_hash', 'message_id', 'synthetic-', str_repeat('a', 64), 'bounce_reason', 'No such user', 'example.test'] as $hidden) {
            $this->assertStringNotContainsString($hidden, $response->getContent());
        }

        // A complaint after a bounce reports no bounce details; the status follows the invitation.
        $this->mail($created['id'], ['state' => OutboundMailMessage::STATE_COMPLAINED, 'bounce_type' => OutboundMailMessage::BOUNCE_HARD,
            'bounce_reason' => 'left over']);
        $this->action($created['id'], 'revoke')->assertOk();
        $this->action($created['id'], 'status')->assertOk()->assertJsonPath('invitation.status', 'revoked')
            ->assertJsonPath('invitation.delivery.state', 'complained')
            ->assertJsonPath('invitation.delivery.bounce_type', null);

        // A read changes nothing and writes no audit row.
        $audited = AuthAuditLog::query()->count();
        $this->action($created['id'], 'status')->assertOk();
        $this->assertSame($audited, AuthAuditLog::query()->count());
        $this->send("/api/application-invitations/{$created['id']}/status", '{"email":"x@example.test"}')->assertUnprocessable()
            ->assertJsonPath('error', 'invalid_request');
    }

    public function test_an_application_reads_which_subject_accepted_its_invitation(): void
    {
        $person = User::factory()->create(['email' => 'person@example.test', 'subject' => '01JSYNTHETICPERSONBBBBBBBB']);
        $created = $this->create('person@example.test')->json('invitation');
        // An account holds the address already; that says nothing until it accepts.
        $this->action($created['id'], 'status')->assertOk()->assertJsonPath('invitation.status', 'pending')
            ->assertJsonPath('invitation.accepted_by', null);

        $this->actingAs($person)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $person->credential_version]);
        $this->post($this->path($created['link']).'/accept')->assertRedirect('/invitations/accepted');
        $this->action($created['id'], 'status')->assertOk()->assertJsonPath('invitation.status', 'accepted')
            ->assertJsonPath('invitation.accepted_by', '01JSYNTHETICPERSONBBBBBBBB');

        // It names the account that accepted, not whoever holds the invited address now.
        $person->forceFill(['email' => 'moved@example.test'])->save();
        User::factory()->create(['email' => 'person@example.test']);
        $this->action($created['id'], 'status')->assertOk()->assertJsonPath('invitation.accepted_by', '01JSYNTHETICPERSONBBBBBBBB');
        // Another application's client learns nothing.
        $this->action($created['id'], 'status', 'other-app')->assertNotFound()->assertJsonMissingPath('invitation');

        $person->delete();
        $this->action($created['id'], 'status')->assertOk()->assertJsonPath('invitation.status', 'accepted')
            ->assertJsonPath('invitation.accepted_by', null);
    }

    public function test_the_subject_that_accepted_is_the_new_accounts_when_accepting_created_it(): void
    {
        $created = $this->create('person@example.test')->json('invitation');
        $this->acceptAsNewPerson($created['link']);

        $this->action($created['id'], 'status')->assertOk()->assertJsonPath('invitation.accepted_by',
            User::query()->where('email', 'person@example.test')->sole()->providerSubject());
    }

    public function test_reading_an_invitation_needs_the_same_credentials_as_every_other_call(): void
    {
        $created = $this->create('person@example.test')->json('invitation');
        $path = "/api/application-invitations/{$created['id']}/status";

        $this->send($path, '{}', token: '')->assertUnauthorized()->assertJsonPath('error', 'invalid_token');
        $this->send($path, '{}', assertion: '')->assertUnauthorized()->assertJsonPath('error', 'invalid_actor_assertion');
        // An assertion signed for another invitation's URL does not read this one.
        $this->send($path, '{}', assertion: $this->assertion(['aud' => self::ISSUER.'/api/application-invitations/999999/status']))
            ->assertUnauthorized()->assertJsonPath('error', 'invalid_actor_assertion');
        // Not a GET: the assertion names the method and covers a body.
        $this->getJson($path, ['Authorization' => 'Bearer '.$this->token('example-app')])->assertStatus(405);
    }

    public function test_revoke_stops_the_link_and_is_idempotent_but_an_accepted_invitation_stays(): void
    {
        $created = $this->create('person@example.test')->json('invitation');
        $this->action($created['id'], 'revoke')->assertOk()->assertExactJson(['invitation' => ['id' => $created['id'], 'status' => 'revoked']]);
        $this->action($created['id'], 'revoke')->assertOk()->assertJsonPath('invitation.status', 'revoked');
        $this->get($this->path($created['link']))->assertNotFound();
        $this->assertSame(1, AuthAuditLog::query()->where('event', InvitationAudit::REVOKED)->count());

        $accepted = $this->create('other@example.test')->json('invitation');
        $this->acceptAsNewPerson($accepted['link']);
        $this->action($accepted['id'], 'revoke')->assertStatus(409)->assertJsonPath('error', 'invitation_accepted');
    }

    public function test_an_application_reaches_only_invitations_requested_through_its_own_client(): void
    {
        $mine = $this->create('person@example.test')->json('invitation');
        $fromPages = $this->pagesInvitation('person@example.test');

        foreach ([$mine['id'], $fromPages->id, 999999] as $id) {
            foreach (['status', 'resend', 'revoke'] as $action) {
                $this->action($id, $action, application: 'other-app')->assertNotFound()->assertJsonPath('error', 'invitation_not_found');
            }
        }
        foreach (['status', 'resend', 'revoke'] as $action) {
            $this->action($fromPages->id, $action)->assertNotFound()->assertJsonPath('error', 'invitation_not_found');
        }
        $this->assertSame(AccessInvitation::STATUS_PENDING, AccessInvitation::query()->find($mine['id'])->status());
        $this->assertSame(AccessInvitation::STATUS_PENDING, $fromPages->fresh()->status());

        // And the provider's own pages never reach an application's invitation.
        $this->expectException(NotFoundHttpException::class);
        app(AccessInvitationService::class)->revoke(Request::create('/'), $this->actor, AccessInvitation::query()->find($mine['id']));
    }

    public function test_accepting_creates_the_account_and_admits_it_to_the_application_through_its_list(): void
    {
        // The invitation admits through the requesting client; the person entry it leaves on the
        // application's list then grants every sign-in client of the application, this second one too.
        $second = PassportClient::create(['id' => (string) Str::uuid(), 'name' => 'Example Second Client', 'secret' => 'second-secret',
            'grant_types' => ['authorization_code'], 'redirect_uris' => ['https://second.example.test/callback'], 'revoked' => false]);
        RegisteredApplication::query()->where('key', 'example-app')->sole()->clients()->attach($second->id);

        $created = $this->create('person@example.test')->json('invitation');
        $this->acceptAsNewPerson($created['link'])->assertRedirect('/invitations/accepted');

        $person = User::query()->where('email', 'person@example.test')->sole();
        // Created only with the code emailed to the address, so the address is proven.
        $this->assertNotNull($person->email_verified_at);
        $this->assertDatabaseHas('application_access_entries', ['subject' => $person->id, 'source' => ApplicationAccessEntry::SOURCE_INVITATION, 'source_id' => (string) $created['id']]);
        $this->assertEqualsCanonicalizing([$this->clients['example-app']->id, $second->id],
            DB::table('oauth_client_grants')->where('subject', $person->id)->pluck('oauth_client_id')->all());
        $this->assertSame('user', $person->user_role);
        // No delegated access call: nothing to apply (stray requests would fail the test).
        Http::assertNothingSent();
        $invitation = AccessInvitation::query()->find($created['id']);
        $this->assertSame(AccessInvitation::STATUS_ACCEPTED, $invitation->status());
        $this->assertNull($invitation->roles_status);

        $accepted = AuthAuditLog::query()->where('event', InvitationAudit::ACCEPTED)->sole();
        $this->assertSame([$this->clients['example-app']->id], $accepted->metadata['oauth_client_ids']);
        $this->assertSame('application', $accepted->metadata['via']);
        $this->assertSame((string) $this->actor->id, $accepted->metadata['actor_subject']);
        $this->assertTrue($accepted->metadata['link_returned']);
        $this->assertTrue($accepted->metadata['account_created']);
        $this->get('/invitations/accepted')->assertOk()->assertDontSee('could not be set up yet');
    }

    /**
     * The create-account form on an invitation or sign-up link stacks each label above its own
     * full-width field, as the sign-in and password reset pages do. With labels wrapped inline
     * around bare inputs, every field sat at its own ragged indent.
     */
    public function test_create_account_form_labels_each_field_above_it(): void
    {
        $created = $this->create('person@example.test')->json('invitation');
        $link = $this->path($created['link']);
        $this->assertNotNull($this->requestCode($link));

        $page = $this->get($link)->assertOk()->assertSee('data-test="invitation-create-account"', false)->getContent();

        foreach (['invitation-code', 'invitation-email', 'invitation-name', 'invitation-password', 'invitation-password-confirmation'] as $id) {
            $this->assertMatchesRegularExpression('/<label[^>]*for="'.$id.'"/', $page, "No label points at {$id}.");
            $this->assertSame(1, preg_match('/<input\b[^>]*\bid="'.$id.'"[^>]*>/', $page, $input), "No field {$id}.");
            $this->assertMatchesRegularExpression('/\bclass="[^"]*\bw-full\b/', $input[0], "{$id} is not a full-width field.");
        }
        $this->assertStringNotContainsString('<label class="block">', $page);
    }

    public function test_invitation_password_uses_instance_minimum_without_bypassing_email_verification(): void
    {
        config(['auth-manager.password_min_length' => 8]);
        $created = $this->create('person@example.test')->json('invitation');
        $link = $this->path($created['link']);
        $password = ['password' => '12345678', 'password_confirmation' => '12345678'];
        $this->post($link.'/accept', array_replace($this->newPerson(), $password))
            ->assertSessionHasErrors('code')->assertSessionDoesntHaveErrors('password');
        $code = $this->requestCode($link);
        $this->assertNotNull($code);
        $this->get($link)->assertOk()->assertSee('minlength="8"', false)->assertSee('At least 8 characters.')->assertDontSee('At least 12 characters.');
        $this->post($link.'/accept', array_replace($this->newPerson($code), ['password' => '1234567', 'password_confirmation' => '1234567']))
            ->assertSessionHasErrors('password');
        $this->post($link.'/accept', array_replace($this->newPerson($code), $password))->assertRedirect('/invitations/accepted');
        $person = User::where('email', 'person@example.test')->sole();
        $this->assertNotNull($person->email_verified_at);
        $this->assertTrue(Hash::check('12345678', $person->password));
    }

    public function test_an_existing_account_signs_in_and_accepts(): void
    {
        $person = User::factory()->create(['email' => 'person@example.test', 'password' => Hash::make('person-password-example')]);
        $created = $this->create('Person@example.test')->json('invitation');

        $this->actingAs($person)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $person->credential_version]);
        $this->get($this->path($created['link']))->assertOk()->assertSee('Accept invitation');
        $this->post($this->path($created['link']).'/accept')->assertRedirect('/invitations/accepted');

        $this->assertSame([$this->clients['example-app']->id], DB::table('oauth_client_grants')->where('subject', $person->id)->pluck('oauth_client_id')->all());
        // Immediate, as before: no code asked for or sent.
        Mail::assertNotSent(InvitationCodeMail::class);
    }

    public function test_creating_an_account_from_an_applications_link_needs_the_code_emailed_to_the_address(): void
    {
        $created = $this->create('Person@example.test')->json('invitation');
        $link = $this->path($created['link']);

        // Before any code: no way to create the account, with or without a guess.
        $this->get($link)->assertOk()->assertSee('Email me a code')->assertDontSee('Create account and accept');
        $this->post($link.'/accept', $this->newPerson())->assertRedirect($link)->assertSessionHasErrors('code');
        $this->post($link.'/accept', $this->newPerson('000000'))->assertRedirect($link)->assertSessionHasErrors('code');
        $this->assertSame(0, User::query()->where('email', 'Person@example.test')->count());

        $this->post($link.'/code')->assertRedirect($link)->assertSessionHas('invitation_code_sent');
        Mail::assertSent(InvitationCodeMail::class, 1);
        $mail = Mail::sent(InvitationCodeMail::class)->sole();
        $this->assertTrue($mail->hasTo('Person@example.test'));
        $this->assertSame('Example Application', $mail->applicationName);
        $this->assertMatchesRegularExpression('/^\d{6}$/', $mail->code);
        $body = $mail->render();
        $this->assertStringContainsString($mail->code, $body);
        $this->assertStringNotContainsString('/invitations/', $body);
        $this->get($link)->assertOk()->assertSee('Create account and accept')->assertDontSee($mail->code);

        $invitation = AccessInvitation::query()->find($created['id']);
        $stored = InvitationAcceptanceCode::query()->where('access_invitation_id', $invitation->id)->sole();
        $this->assertNotSame($mail->code, $stored->code_hash);
        $this->assertStringNotContainsString($mail->code, $stored->code_hash);
        $this->assertSame(hash('sha256', 'person@example.test'), $stored->address_hash);
        $sent = AuthAuditLog::query()->where('event', InvitationAudit::CODE_SENT)->sole();
        $this->assertTrue($sent->succeeded);
        $this->assertNull($sent->acting_user_id);
        $this->assertSame('application', $sent->metadata['via']);
        $this->assertSame($this->clients['example-app']->id, $sent->metadata['oauth_client_id']);
        $this->assertStringNotContainsString('example.test', json_encode($sent->metadata));
        $this->assertStringNotContainsString($mail->code, json_encode($sent->metadata));

        $this->post($link.'/accept', $this->newPerson($mail->code))->assertRedirect('/invitations/accepted');
        $person = User::query()->where('email', 'Person@example.test')->sole();
        $this->assertNotNull($person->email_verified_at);
        $this->assertAuthenticatedAs($person);
        $this->assertSame([$this->clients['example-app']->id], DB::table('oauth_client_grants')->where('subject', $person->id)->pluck('oauth_client_id')->all());
        $this->assertTrue(AuthAuditLog::query()->where('event', InvitationAudit::ACCEPTED)->sole()->metadata['address_verified']);
        $this->assertFalse(AccessInvitation::query()->find($created['id'])->verificationCodeLive());

        // Spent: the same link and code create nothing more.
        $this->post('/logout');
        $this->post($link.'/accept', $this->newPerson($mail->code))->assertNotFound();
        $this->assertSame(1, User::query()->where('email', 'Person@example.test')->count());
    }

    public function test_wrong_expired_and_exhausted_codes_are_rejected_with_bounded_attempts(): void
    {
        $created = $this->create('person@example.test')->json('invitation');
        $link = $this->path($created['link']);
        $code = $this->requestCode($link);
        $wrong = $code === '123456' ? '654321' : '123456';

        for ($attempt = 1; $attempt <= 5; $attempt++) {
            $this->post($link.'/accept', $this->newPerson($wrong))->assertRedirect($link)->assertSessionHasErrors('code');
        }
        // The fifth wrong code spent this one: even the right code no longer works.
        $this->post($link.'/accept', $this->newPerson($code))->assertRedirect($link)->assertSessionHasErrors('code');
        $this->get($link)->assertOk()->assertSee('Email me a code');
        $this->assertSame(0, User::query()->where('email', 'person@example.test')->count());
        $rejected = AuthAuditLog::query()->where('event', InvitationAudit::CODE_REJECTED)->orderBy('id')->get();
        $this->assertSame(['incorrect', 'incorrect', 'incorrect', 'incorrect', 'exhausted', 'missing'], $rejected->pluck('metadata.reason')->all());
        $this->assertFalse($rejected->first()->succeeded);

        // A code expires.
        $expiring = $this->requestCode($link);
        $this->travel(16)->minutes();
        $this->post($link.'/accept', $this->newPerson($expiring))->assertRedirect($link)->assertSessionHasErrors('code');
        $this->assertSame('expired', AuthAuditLog::query()->where('event', InvitationAudit::CODE_REJECTED)->latest('id')->first()->metadata['reason']);
        $this->assertSame(0, User::query()->where('email', 'person@example.test')->count());

        // A new code still works after both.
        $this->post($link.'/accept', $this->newPerson($this->requestCode($link)))->assertRedirect('/invitations/accepted');
        $this->assertNotNull(User::query()->where('email', 'person@example.test')->sole()->email_verified_at);
    }

    public function test_a_refused_form_never_keeps_the_code_in_the_session(): void
    {
        $link = $this->path($this->create('person@example.test')->json('invitation.link'));
        $code = $this->requestCode($link);

        // The name and password fail validation before the code is looked at; the code is still live.
        $this->post($link.'/accept', ['name' => 'Example Person', 'password' => 'a-new-password-example',
            'password_confirmation' => 'something-else-entirely', 'code' => $code])->assertSessionHasErrors('password');
        $this->assertSame('Example Person', session()->getOldInput('name'));
        $this->assertArrayNotHasKey('code', session()->getOldInput());
        $this->assertStringNotContainsString($code, (string) json_encode(session()->all()));
    }

    public function test_a_code_is_bound_to_its_invitation_and_its_current_link(): void
    {
        $mine = $this->create('person@example.test')->json('invitation');
        $other = $this->create('person@example.test', application: 'other-app')->json('invitation');
        $mineCode = $this->requestCode($this->path($mine['link']));
        $otherCode = $this->requestCode($this->path($other['link']));
        if ($otherCode === $mineCode) {
            // One chance in a million; a second send gives a different code.
            $otherCode = $this->requestCode($this->path($other['link']));
        }
        $this->assertNotNull($mineCode);
        $this->assertNotSame($mineCode, $otherCode);

        // Another invitation's code, for the same address, does not work here.
        $this->post($this->path($mine['link']).'/accept', $this->newPerson($otherCode))->assertSessionHasErrors('code');
        $this->post($this->path($other['link']).'/accept', $this->newPerson($mineCode))->assertSessionHasErrors('code');

        // A resend replaces the link and drops its code.
        $resent = $this->action($mine['id'], 'resend')->assertOk()->json('invitation');
        $this->assertSame(0, InvitationAcceptanceCode::query()->where('access_invitation_id', $mine['id'])->count());
        $this->post($this->path($resent['link']).'/accept', $this->newPerson($mineCode))->assertSessionHasErrors('code');
        $this->assertSame(0, User::query()->where('email', 'person@example.test')->count());
    }

    public function test_code_sends_are_bounded_and_fail_closed_without_mail(): void
    {
        config(['application-invitations.verification.max_sends' => 2, 'application-invitations.verification.per_address_per_hour' => 3]);
        $first = $this->path($this->create('person@example.test')->json('invitation.link'));
        $this->requestCode($first);
        $this->requestCode($first);
        $this->post($first.'/code')->assertRedirect($first)->assertSessionHas('invitation_error');
        Mail::assertSent(InvitationCodeMail::class, 2);

        // Per address, across invitations.
        $second = $this->path($this->create('person@example.test', application: 'other-app')->json('invitation.link'));
        $this->requestCode($second);
        $this->post($second.'/code')->assertSessionHas('invitation_error');
        Mail::assertSent(InvitationCodeMail::class, 3);
        $refusals = AuthAuditLog::query()->where('event', InvitationAudit::CODE_SENT)->where('succeeded', false)->orderBy('id')->get()->pluck('metadata.reason')->all();
        $this->assertSame(['send_limit', 'rate_limited'], $refusals);

        // No delivering mailer: no code, so no account.
        config(['application-invitations.verification.max_sends' => 5, 'application-invitations.verification.per_address_per_hour' => 50]);
        $third = $this->create('third@example.test')->json('invitation');
        config(['mail.default' => 'log']);
        $this->post($this->path($third['link']).'/code')->assertSessionHas('invitation_error');
        $this->assertSame(0, InvitationAcceptanceCode::query()->where('access_invitation_id', $third['id'])->count());

        // A transport failure leaves no usable code either.
        Mail::swap(Mail::getFacadeRoot()->manager);
        config(['mail.default' => 'brevo', 'services.brevo.dsn' => null]);
        $this->post($this->path($third['link']).'/code')->assertSessionHas('invitation_error');
        $this->assertSame(0, InvitationAcceptanceCode::query()->where('access_invitation_id', $third['id'])->count());
        $this->assertSame(['mail_unavailable', 'delivery_failed'], AuthAuditLog::query()->where('event', InvitationAudit::CODE_SENT)
            ->where('succeeded', false)->orderBy('id')->get()->pluck('metadata.reason')->slice(2)->values()->all());
        $this->assertSame(0, User::query()->where('email', 'third@example.test')->count());
    }

    public function test_the_per_address_code_limit_holds_when_concurrent_requests_all_see_it_unspent(): void
    {
        config(['application-invitations.verification.per_address_per_hour' => 1]);
        $links = array_map(fn (string $application): string => $this->path($this->create('person@example.test', application: $application)->json('invitation.link')),
            ['example-app', 'other-app']);
        // Every request checks before any has counted, as concurrent ones would: only the count each
        // request itself takes may decide.
        $limiter = Mockery::mock(app(CacheRateLimiter::class))->makePartial();
        $limiter->shouldReceive('tooManyAttempts')->andReturnFalse();
        $this->app->instance(CacheRateLimiter::class, $limiter);
        RateLimiter::swap($limiter);

        foreach ($links as $link) {
            $this->post($link.'/code')->assertRedirect($link);
        }
        Mail::assertSent(InvitationCodeMail::class, 1);
    }

    public function test_a_code_email_is_never_sent_inside_a_database_transaction(): void
    {
        // The test itself runs inside RefreshDatabase's transaction: anything deeper is the code's own.
        $baseline = DB::transactionLevel();
        $recorder = new class(Mail::getFacadeRoot()->manager) extends MailFake
        {
            /** @var list<int> */
            public array $levels = [];

            public function send($view, array $data = [], $callback = null)
            {
                $this->levels[] = DB::transactionLevel();

                return parent::send($view, $data, $callback);
            }
        };
        Mail::swap($recorder);

        $link = $this->path($this->create('person@example.test')->json('invitation.link'));
        $this->post($link.'/code')->assertSessionHas('invitation_code_sent');
        $this->post($link.'/code')->assertSessionHas('invitation_code_sent');

        $this->assertCount(3, $recorder->levels);
        $this->assertSame([$baseline, $baseline, $baseline], $recorder->levels);
    }

    public function test_a_double_click_gives_two_codes_and_either_works_once(): void
    {
        foreach (['first' => 'example-app', 'second' => 'other-app'] as $which => $application) {
            $email = "{$which}@example.test";
            $link = $this->path($this->create($email, application: $application)->json('invitation.link'));
            $codes = ['first' => $this->requestCode($link), 'second' => $this->requestCode($link)];
            $this->assertNotNull($codes['first']);
            $this->assertNotNull($codes['second']);

            $this->post($link.'/accept', $this->newPerson($codes[$which]))->assertRedirect('/invitations/accepted');
            $this->assertNotNull(User::query()->where('email', $email)->sole()->email_verified_at);
            $this->post('/logout');
            $this->post($link.'/accept', $this->newPerson($codes[$which]))->assertNotFound();
        }
    }

    public function test_a_failed_send_does_not_use_the_address_budget(): void
    {
        config(['application-invitations.verification.per_address_per_hour' => 1]);
        $link = $this->path($this->create('person@example.test')->json('invitation.link'));

        $fake = Mail::getFacadeRoot();
        Mail::swap($fake->manager);
        config(['mail.default' => 'brevo', 'services.brevo.dsn' => null]);
        $this->post($link.'/code')->assertSessionHas('invitation_error');
        Mail::swap($fake);
        config(['mail.default' => 'smtp']);

        // Nothing reached the address, so its one code an hour is still there.
        $code = $this->requestCode($link);
        $this->assertNotNull($code);
        $this->post($link.'/accept', $this->newPerson($code))->assertRedirect('/invitations/accepted');
    }

    public function test_a_failed_send_refunds_only_its_own_link(): void
    {
        config(['application-invitations.verification.max_sends' => 1]);
        $created = $this->create('person@example.test')->json('invitation');
        $old = basename($this->path($created['link']));
        $new = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');

        // While the old link's code is being sent, the application resends (a new link) and the new
        // link's one code goes out; then the old link's email fails.
        $mailer = new class(Mail::getFacadeRoot()->manager) extends MailFake
        {
            public ?\Closure $during = null;

            public function send($view, array $data = [], $callback = null)
            {
                if ($this->during !== null) {
                    $during = $this->during;
                    $this->during = null;
                    $during();
                    throw new \RuntimeException('Synthetic transport failure.');
                }

                return parent::send($view, $data, $callback);
            }
        };
        $mailer->during = function () use ($created, $new): void {
            AccessInvitation::query()->whereKey($created['id'])->update(['token_hash' => AccessInvitation::hashToken($new),
                'verification_send_count' => 0, 'verification_attempts' => 0]);
            InvitationAcceptanceCode::query()->where('access_invitation_id', $created['id'])->delete();
            $this->assertSame(InvitationAddressVerification::SENT, app(InvitationAddressVerification::class)
                ->send(Request::create('/'), AccessInvitation::query()->find($created['id']), AccessInvitation::hashToken($new), 'Example Application'));
        };
        Mail::swap($mailer);

        $this->post("/invitations/{$old}/code")->assertSessionHas('invitation_error');
        Mail::assertSent(InvitationCodeMail::class, 1);

        // The old link's failure gave back the old link's count, not the new link's.
        $this->assertSame(1, AccessInvitation::query()->find($created['id'])->verification_send_count);
        $this->post("/invitations/{$new}/code")->assertSessionHas('invitation_error');
        Mail::assertSent(InvitationCodeMail::class, 1);
    }

    public function test_one_code_verified_twice_at_once_admits_once(): void
    {
        $created = $this->create('person@example.test')->json('invitation');
        $link = $this->path($created['link']);
        $code = $this->requestCode($link);
        $token = basename($link);
        // Both requests loaded the pending invitation before either committed.
        $first = AccessInvitation::query()->find($created['id']);
        $second = AccessInvitation::query()->find($created['id']);
        $service = app(AccessInvitationService::class);
        $account = ['name' => 'Example Person', 'password' => 'a-new-password-example', 'code' => $code];

        [$person, $made] = $service->accept(Request::create('/'), $first, AccessInvitation::hashToken($token), null, $account);
        $this->assertTrue($made);
        try {
            $service->accept(Request::create('/'), $second, AccessInvitation::hashToken($token), null, $account);
            $this->fail('The same code admitted twice.');
        } catch (InvitationUnavailable) {
        }
        // And the code itself is spent, whoever holds a stale view of the invitation.
        $this->assertNotSame(InvitationAddressVerification::VERIFIED, app(InvitationAddressVerification::class)->consume(Request::create('/'), $second, $code));
        $this->assertSame(1, User::query()->where('email', 'person@example.test')->count());
        $this->assertSame([$person->id], DB::table('oauth_client_grants')->where('oauth_client_id', $this->clients['example-app']->id)
            ->where('subject', '!=', $this->actor->id)->pluck('subject')->all());
    }

    public function test_the_last_delivered_code_stays_usable_when_a_later_send_fails(): void
    {
        $link = $this->path($this->create('person@example.test')->json('invitation.link'));
        $delivered = $this->requestCode($link);

        $fake = Mail::getFacadeRoot();
        Mail::swap($fake->manager);
        config(['mail.default' => 'brevo', 'services.brevo.dsn' => null]);
        $this->post($link.'/code')->assertSessionHas('invitation_error');
        Mail::swap($fake);
        config(['mail.default' => 'smtp']);

        // The failed send changed nothing: the code in the person's inbox still creates the account.
        $this->post($link.'/accept', $this->newPerson($delivered))->assertRedirect('/invitations/accepted');
        $this->assertNotNull(User::query()->where('email', 'person@example.test')->sole()->email_verified_at);
    }

    public function test_expired_codes_are_pruned_hourly(): void
    {
        $link = $this->path($this->create('person@example.test')->json('invitation.link'));
        $this->requestCode($link);
        $this->travel(16)->minutes();
        $live = $this->requestCode($link);

        $this->assertSame(1, InvitationAcceptanceCode::pruneExpired());
        $this->assertSame(1, InvitationAcceptanceCode::query()->count());
        $this->post($link.'/accept', $this->newPerson($live))->assertRedirect('/invitations/accepted');

        $event = collect(app(Schedule::class)->events())
            ->first(static fn ($event): bool => $event->description === 'application-invitations:prune-codes');
        $this->assertNotNull($event);
        $this->assertSame('0 * * * *', $event->expression);
        $this->assertTrue($event->withoutOverlapping);
    }

    public function test_the_application_holding_the_link_alone_cannot_create_the_account(): void
    {
        // Everything the application can do: create, resend, open the link, ask for codes and guess.
        $created = $this->create('person@example.test')->json('invitation');
        $resent = $this->action($created['id'], 'resend')->assertOk();
        $link = $this->path($resent->json('invitation.link'));
        $asked = $this->post($link.'/code');
        $code = Mail::sent(InvitationCodeMail::class)->sole()->code;
        foreach ([$resent, $asked, $this->get($link)] as $response) {
            $this->assertStringNotContainsString($code, (string) $response->getContent());
        }
        $this->assertStringNotContainsString($code, (string) json_encode(session()->all()));
        Mail::assertSent(InvitationCodeMail::class, fn (InvitationCodeMail $mail): bool => $mail->hasTo('person@example.test') && count($mail->to) === 1);

        foreach (['000000', '111111', '222222', '333333', '444444', '555555'] as $guess) {
            if ($guess !== $code) {
                $this->post($link.'/accept', $this->newPerson($guess));
            }
        }
        $this->assertSame(0, User::query()->where('email', 'person@example.test')->count());
        $this->assertSame(AccessInvitation::STATUS_PENDING, AccessInvitation::query()->find($created['id'])->status());
    }

    public function test_an_existing_account_and_the_providers_own_invitations_need_no_code(): void
    {
        // An existing account: no code is offered or sent, signed in or not.
        User::factory()->create(['email' => 'existing@example.test']);
        $existing = $this->path($this->create('existing@example.test')->json('invitation.link'));
        $this->get($existing)->assertOk()->assertDontSee('Email me a code');
        $this->post($existing.'/code')->assertRedirect($existing);

        // The provider's own invitations keep creating accounts as before.
        config(['delegated-access.invitations.enabled' => true]);
        $token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $fromPages = $this->pagesInvitation('person@example.test', $token);
        $fromPages->forceFill(['link_handed_over' => false, 'access' => ['application_admin' => false, 'workspaces' => []]])->save();
        $this->get("/invitations/{$token}")->assertOk()->assertSee('Create account and accept')->assertDontSee('Email me a code');
        $this->post("/invitations/{$token}/code")->assertRedirect("/invitations/{$token}");
        Mail::assertNotSent(InvitationCodeMail::class);
        $this->post("/invitations/{$token}/accept", $this->newPerson())->assertRedirect('/invitations/accepted');
        $this->assertNotNull(User::query()->where('email', 'person@example.test')->sole()->email_verified_at);
        $this->assertSame(0, AuthAuditLog::query()->whereIn('event', [InvitationAudit::CODE_SENT, InvitationAudit::CODE_REJECTED])->count());
    }

    public function test_a_link_stops_admitting_when_the_application_is_switched_off_or_loses_its_client(): void
    {
        $created = $this->create('person@example.test')->json('invitation');

        config(['application-invitations.applications' => ['other-app']]);
        $this->get($this->path($created['link']))->assertNotFound();
        $this->acceptAsNewPerson($created['link'])->assertNotFound();

        config(['application-invitations.applications' => ['example-app']]);
        RegisteredApplication::query()->where('key', 'example-app')->sole()->clients()->detach($this->clients['example-app']->id);
        $this->get($this->path($created['link']))->assertNotFound();

        $this->assertSame(0, User::query()->where('email', 'person@example.test')->count());
        $this->assertSame(0, DB::table('oauth_client_grants')->where('oauth_client_id', $this->clients['example-app']->id)->where('subject', '!=', $this->actor->id)->count());
    }

    public function test_rate_limits_per_actor_per_application_and_per_recipient(): void
    {
        config(['application-invitations.per_actor_per_hour' => 2]);
        $this->create('one@example.test')->assertCreated();
        $this->create('two@example.test')->assertCreated();
        $this->create('three@example.test')->assertStatus(429)->assertJsonPath('error', 'rate_limited')
            ->assertJsonPath('limit', 'actor')->assertHeader('Retry-After');

        config(['application-invitations.per_actor_per_hour' => 100, 'application-invitations.per_application_per_hour' => 3]);
        $colleague = User::factory()->create(['email' => 'colleague@example.test']);
        $this->grant($colleague, 'example-app');
        $this->create('three@example.test', actor: $colleague)->assertCreated();
        $this->create('four@example.test', actor: $colleague)->assertStatus(429)->assertJsonPath('limit', 'application');
        // Another application has its own budget.
        $this->create('four@example.test', application: 'other-app')->assertCreated();

        config(['application-invitations.per_application_per_hour' => 100, 'delegated-access.invitations.per_recipient_per_day' => 2]);
        $this->create('four@example.test', application: 'other-app')->assertCreated();
        $this->create('four@example.test')->assertStatus(429)->assertJsonPath('limit', 'recipient');

        // A resend sends mail, so it counts too.
        $created = AccessInvitation::query()->where('email', 'one@example.test')->sole();
        config(['delegated-access.invitations.per_recipient_per_day' => 1]);
        $this->action($created->id, 'resend')->assertStatus(429)->assertJsonPath('limit', 'recipient');

        $this->assertSame(5, AccessInvitation::query()->count());
    }

    public function test_the_operator_command_shows_readiness_and_toggles_client_credentials_on_sign_in_clients_only(): void
    {
        $public = PassportClient::create(['id' => (string) Str::uuid(), 'name' => 'Example Public Client', 'secret' => null,
            'grant_types' => ['authorization_code'], 'redirect_uris' => ['https://public.example.test/callback'], 'revoked' => false]);
        RegisteredApplication::query()->where('key', 'example-app')->sole()->clients()->attach($public->id);
        $this->clients['example-app']->forceFill(['grant_types' => ['authorization_code', 'refresh_token']])->save();

        $this->artisan('auth-manager:application-invitations', ['key' => 'example-app'])
            ->expectsOutputToContain('example-app-v1')->assertSuccessful();
        $this->assertSame(['authorization_code', 'refresh_token'], $this->clients['example-app']->fresh()->grant_types);

        $this->artisan('auth-manager:application-invitations', ['key' => 'example-app', '--allow-client-credentials' => true])->assertSuccessful();
        $this->assertSame(['authorization_code', 'refresh_token', 'client_credentials'], $this->clients['example-app']->fresh()->grant_types);
        $this->assertSame(['authorization_code'], $public->fresh()->grant_types);
        $this->assertSame(1, AuthAuditLog::query()->where('event', 'application_invitation_client_credentials_allowed')->count());

        $client = $this->clients['example-app'];
        $row = fn (string $scopeCeiling, string $ready): array => ["{$client->name} ({$client->id})", 'yes', 'yes', $scopeCeiling, $ready];
        $headers = ['OAuth client', 'Confidential sign-in client', 'Client credentials', 'Scope ceiling allows '.ApplicationInvitations::SCOPE, 'Can request invitations'];
        $publicRow = ["Example Public Client ({$public->id})", 'no', 'no', 'yes', 'no'];
        $this->artisan('auth-manager:application-invitations', ['key' => 'example-app'])->expectsTable($headers, [$row('yes', 'yes'), $publicRow])->assertSuccessful();
        // A stored scope ceiling without the invitation scope: Passport would drop it from the token.
        $client->forceFill(['scopes' => ['identity:read']])->save();
        $this->artisan('auth-manager:application-invitations', ['key' => 'example-app'])->expectsTable($headers, [$row('no', 'no'), $publicRow])->assertSuccessful();
        $client->forceFill(['scopes' => ['identity:read', ApplicationInvitations::SCOPE]])->save();
        $this->artisan('auth-manager:application-invitations', ['key' => 'example-app'])->expectsTable($headers, [$row('yes', 'yes'), $publicRow])->assertSuccessful();

        // A listed key file that is missing or not a public key cannot verify anything.
        File::put($this->oauthKeyDirectory.'/not-a-key.pem', 'not a key');
        foreach (['missing' => $this->oauthKeyDirectory.'/missing.pem', 'not a key' => $this->oauthKeyDirectory.'/not-a-key.pem'] as $path) {
            config(['application-invitations.keys_environment' => "example-app|example-app-v1|{$path}"]);
            $this->artisan('auth-manager:application-invitations', ['key' => 'example-app'])
                ->expectsOutputToContain('not a readable public key')->expectsTable($headers, [$row('yes', 'no'), $publicRow])->assertSuccessful();
            $this->create('person@example.test')->assertStatus(503)->assertJsonPath('error', 'invalid_configuration');
        }

        $this->artisan('auth-manager:application-invitations', ['key' => 'example-app', '--remove-client-credentials' => true])->assertSuccessful();
        $this->assertSame(['authorization_code', 'refresh_token'], $this->clients['example-app']->fresh()->grant_types);
        $this->artisan('auth-manager:application-invitations', ['key' => 'missing-app'])->assertFailed();
    }

    // ---------------------------------------------------------------------------------------------

    public function test_an_administrator_adds_groups_to_the_applications_invitation_which_the_application_never_sees_or_sets(): void
    {
        $staff = AccessGroup::query()->create(['name' => 'Synthetic Staff']);
        $wider = AccessGroup::query()->create(['name' => 'Synthetic Wider']);
        // The API takes no groups.
        $this->send('/api/application-invitations', json_encode(['email' => 'person@example.test', 'groups' => [$staff->id]]), 'example-app')
            ->assertUnprocessable()->assertJsonStructure(['errors' => ['groups']]);
        $created = $this->create('person@example.test')->assertCreated()->json('invitation');
        $invitation = AccessInvitation::query()->sole();
        $answer = $this->action($created['id'], 'status')->assertOk()->json();

        $admin = User::factory()->create(['user_role' => 'admin']);
        $path = '/api/admin/applications/example-app/access/invitations';
        $change = function (AccessInvitation $invitation) use ($admin, $staff, $path): TestResponse {
            $signOut = function (): void {
                Auth::logout();
                $this->flushSession();
            };
            $signOut();

            return tap($this->actingAs($admin)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $admin->credential_version])
                ->putJson("{$path}/{$invitation->id}/groups", ['groups' => [$staff->id], 'revision' => $invitation->fresh()->revision('groups')]), $signOut);
        };
        $change($invitation)->assertOk()->assertJsonPath('pending.0.source', 'application')->assertJsonPath('pending.0.group_ids', [$staff->id]);
        Mail::assertSent(AccessInvitationMail::class, 1);
        $this->assertSame(['application_admin' => false, 'workspaces' => []], $invitation->fresh()->access);
        $this->assertSame($this->actor->id, $invitation->fresh()->inviter_id);
        $this->assertSame($answer, $this->action($created['id'], 'status')->assertOk()->json(), 'The application learns nothing.');

        // The application may send it again, which keeps the groups, but not widen them.
        $this->send("/api/application-invitations/{$created['id']}/resend", json_encode(['groups' => [$wider->id]]), 'example-app')->assertUnprocessable();
        $link = $this->action($created['id'], 'resend')->assertOk()->json('invitation.link');
        $this->assertSame([[$staff->id], $admin->id], [$invitation->fresh()->groupIds(), $invitation->fresh()->groups_chosen_by]);

        $this->acceptAsNewPerson($link)->assertRedirect('/invitations/accepted');
        $person = User::query()->where('email', 'person@example.test')->sole();
        $this->assertSame([$staff->id], DB::table('access_group_members')->where('subject', $person->id)->pluck('access_group_id')->all());
        $this->assertSame(['user'], $person->roleNames());

        // Asking again for someone starts without what an administrator added before.
        $first = $this->create('second@example.test')->json('invitation.id');
        $change(AccessInvitation::query()->findOrFail($first))->assertOk();
        $second = $this->create('second@example.test')->assertCreated()->json('invitation.id');
        $this->assertNotSame($first, $second);
        $this->assertNull(AccessInvitation::query()->findOrFail($second)->access_group_ids);
    }

    private function create(string $email, string $application = 'example-app', User|string|null $actor = null, ?string $token = null, ?string $keyId = null): TestResponse
    {
        $body = json_encode(['email' => $email]);

        return $this->send('/api/application-invitations', $body, $application, $actor, $token, keyId: $keyId);
    }

    private function action(int $id, string $action, string $application = 'example-app'): TestResponse
    {
        return $this->send("/api/application-invitations/{$id}/{$action}", '{}', $application);
    }

    /** @param  array<string, mixed>  $attributes */
    private function mail(int $invitationId, array $attributes): OutboundMailMessage
    {
        static $sequence = 0;
        $sequence++;

        return OutboundMailMessage::query()->create([
            'kind' => OutboundMailMessage::KIND_ACCESS_INVITATION, 'message_id' => "synthetic-{$sequence}@relay.example.test",
            'recipient_hash' => str_repeat('a', 64), 'access_invitation_id' => $invitationId, 'state_changed_at' => now(), ...$attributes,
        ]);
    }

    private function pagesInvitation(string $email, ?string $token = null): AccessInvitation
    {
        $normalized = AccessInvitation::normalizeEmail($email);

        return AccessInvitation::query()->create([
            'application' => 'example-app', 'email' => $email, 'email_normalized' => $normalized,
            'token_hash' => AccessInvitation::hashToken($token ?? Str::random(43)), 'pending_key' => AccessInvitation::pendingKey('example-app', $normalized),
            'inviter_id' => $this->actor->id, 'inviter_credential_version' => (int) $this->actor->credential_version,
            'access' => ['application_admin' => true, 'workspaces' => []], 'expires_at' => now()->addDays(7),
        ]);
    }

    /** Accept as someone new, with the code emailed to the address (or a wrong one if none could be sent). */
    private function acceptAsNewPerson(string $link): TestResponse
    {
        $path = $this->path($link);

        return $this->post($path.'/accept', $this->newPerson($this->requestCode($path) ?? '000000'));
    }

    /** @return array<string, string> */
    private function newPerson(?string $code = null): array
    {
        return ['name' => 'Example Person', 'password' => 'a-new-password-example', 'password_confirmation' => 'a-new-password-example',
            ...($code === null ? [] : ['code' => $code])];
    }

    /** Ask for a code on this link's page; the code emailed, or null when none was sent. */
    private function requestCode(string $path): ?string
    {
        $before = Mail::sent(InvitationCodeMail::class)->count();
        $this->post($path.'/code');
        $sent = Mail::sent(InvitationCodeMail::class);

        return $sent->count() > $before ? $sent->last()->code : null;
    }

    private function path(string $link): string
    {
        return (string) parse_url($link, PHP_URL_PATH);
    }
}
