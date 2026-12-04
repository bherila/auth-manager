<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationInviteAllowance;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\AccessListAdministration;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\AccessLists\InviteCodes;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Mail;
use Illuminate\Testing\TestResponse;
use Tests\Fixtures\SignsApplicationRequests;
use Tests\Fixtures\UsesDurableNonces;
use Tests\TestCase;

/**
 * An application manages its own invite codes and allowances, and redeems codes for its people,
 * through its client (docs/application-invitations.md, "Codes and allowances").
 */
class ApplicationInviteAdministrationTest extends TestCase
{
    use RefreshDatabase;
    use SignsApplicationRequests;
    use UsesDurableNonces;

    private const ISSUER = 'https://identity.example.test';

    private User $actor;

    private RegisteredApplication $application;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        $this->setUpNonceStore();
        $keyEntries = $this->setUpApplicationClients(['example-app' => 'Example Application', 'other-app' => 'Other Application']);
        config([
            'auth-manager.issuer' => self::ISSUER,
            'application-invitations.applications' => ['example-app', 'other-app'],
            'application-invitations.administration' => ['example-app', 'other-app'],
            'application-invitations.keys_environment' => implode(',', $keyEntries),
            'application-invitations.nonce_connection' => 'delegated_nonce_test',
            'mail.default' => 'smtp',
        ]);
        Mail::fake();
        Http::preventStrayRequests();

        $this->actor = User::factory()->create(['user_role' => 'user']);
        $this->grant($this->actor, 'example-app');
        $this->grant($this->actor, 'other-app');
        foreach (['example-app', 'other-app'] as $key) {
            app(AccessListAdministration::class)->activate(RegisteredApplication::query()->where('key', $key)->sole(), apply: true);
        }
        $this->application = RegisteredApplication::query()->where('key', 'example-app')->sole();
    }

    protected function tearDown(): void
    {
        $this->tearDownApplicationClients();
        $this->tearDownNonceStore();
        parent::tearDown();
    }

    public function test_managing_needs_the_application_listed_but_redeeming_does_not(): void
    {
        config(['application-invitations.administration' => []]);

        foreach (['/api/application-invite-codes' => '{"max_uses":1}', '/api/application-invite-codes/list' => '{}',
            '/api/application-invite-allowances/list' => '{}'] as $path => $body) {
            $this->send($path, $body)->assertForbidden()->assertJsonPath('error', 'administration_not_enabled');
        }
        $this->send('/api/application-invite-codes/redeem', '{"code":"NOSUCHCODE"}')->assertUnprocessable()->assertJsonPath('error', 'invalid_code');

        config(['application-invitations.administration' => ['example-app'], 'application-invitations.applications' => ['other-app']]);
        $this->send('/api/application-invite-codes/list', '{}')->assertForbidden();
    }

    public function test_an_application_creates_lists_and_revokes_its_own_codes(): void
    {
        $created = $this->send('/api/application-invite-codes', '{"code":"season-2027","label":"Season 2027","max_uses":3,"payload":{"season_id":7}}')
            ->assertCreated()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJsonPath('plaintext', 'season-2027')
            ->assertJsonPath('code.hint', 'SEAS')
            ->assertJsonPath('code.status', 'active')
            ->assertJsonPath('code.uses', 0)
            ->assertJsonPath('code.payload', ['season_id' => 7]);
        $id = (int) $created->json('code.id');
        $code = ApplicationInviteCode::query()->findOrFail($id);
        $this->assertSame((int) $this->actor->id, $code->created_by);
        $this->assertNull($code->owner, 'An application\'s code credits nobody as inviter.');
        $audit = AuthAuditLog::query()->where('event', InviteCodes::EVENT_CREATED)->sole();
        $this->assertSame('application', $audit->metadata['via']);
        $this->assertSame((string) $this->clients['example-app']->id, $audit->metadata['oauth_client_id']);

        $this->send('/api/application-invite-codes', '{"max_uses":1}')->assertCreated()->assertJsonPath('code.uses', 0)
            ->assertJson(fn ($json) => $json->where('plaintext', fn (string $plaintext): bool => preg_match('/^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/', $plaintext) === 1)->etc());
        $this->send('/api/application-invite-codes', '{"code":"SEASON 2027","max_uses":1}')->assertUnprocessable()->assertJsonPath('error', 'invalid_code');
        $this->send('/api/application-invite-codes', '{"max_uses":0}')->assertUnprocessable()->assertJsonPath('error', 'invalid_request');
        $this->send('/api/application-invite-codes', '{"max_uses":1,"owner":1}')->assertUnprocessable();

        $list = $this->send('/api/application-invite-codes/list', '{}')->assertOk()->assertJsonCount(2, 'codes');
        $this->assertStringNotContainsString('season-2027', $list->getContent());
        $this->send('/api/application-invite-codes/list', '{}', 'other-app')->assertOk()->assertJsonCount(0, 'codes');

        $this->send("/api/application-invite-codes/{$id}/revoke", '{}', 'other-app')->assertNotFound()->assertJsonPath('error', 'code_not_found');
        $this->send("/api/application-invite-codes/{$id}/revoke", '{}')->assertOk()->assertJsonPath('code.status', 'revoked');
        $this->assertNotNull($code->fresh()->revoked_at);

        app(AccessListAdministration::class)->deactivate($this->application->fresh());
        $this->send('/api/application-invite-codes', '{"max_uses":1}')->assertStatus(409)->assertJsonPath('error', 'access_list_inactive');
    }

    public function test_an_application_redeems_its_own_codes_for_the_actor_once(): void
    {
        $season = $this->createCode('{"code":"SEASON2027","max_uses":2,"payload":{"season_id":7}}');
        $admitOnly = $this->createCode('{"code":"ADMITONLY","max_uses":2}');
        $foreign = $this->createCode('{"code":"FOREIGN27","max_uses":2,"payload":{"season_id":9}}', 'other-app');

        $this->redeem('season-2027')->assertOk()
            ->assertJsonPath('redemption', ['code_id' => $season, 'admitted' => false, 'redeemed' => true, 'payload' => ['season_id' => 7]]);
        $this->assertSame(1, ApplicationInviteCode::query()->findOrFail($season)->uses);
        $this->redeem('SEASON2027')->assertOk()->assertJsonPath('redemption.redeemed', false)->assertJsonPath('redemption.payload', ['season_id' => 7]);
        $this->assertSame(1, ApplicationInviteCode::query()->findOrFail($season)->uses);

        $this->redeem('ADMITONLY')->assertOk()->assertJsonPath('redemption.redeemed', false)->assertJsonPath('redemption.payload', null);
        $this->assertSame(0, ApplicationInviteCode::query()->findOrFail($admitOnly)->uses);

        // Another application's code is not this one's, whatever its text.
        $this->redeem('FOREIGN27')->assertUnprocessable()->assertJsonPath('error', 'invalid_code');
        $this->assertSame(0, ApplicationInviteCode::query()->findOrFail($foreign)->uses);
        $this->assertSame(1, DB::table('application_invite_code_redemptions')->count());
        $this->assertDatabaseHas('auth_audit_log', ['event' => InviteCodes::EVENT_REJECTED, 'user_id' => $this->actor->id]);
    }

    public function test_a_denied_actor_is_refused_before_redeeming(): void
    {
        $this->createCode('{"code":"SEASON2027","max_uses":2,"payload":{"season_id":7}}');
        app(ApplicationAccessLists::class)->put($this->application->fresh(), ApplicationAccessEntry::PRINCIPAL_PERSON, ApplicationAccessEntry::EFFECT_DENY,
            ApplicationAccessEntry::SOURCE_ADMINISTRATOR, subject: (int) $this->actor->id);
        DB::table('oauth_client_grants')->where('subject', $this->actor->id)->where('oauth_client_id', $this->clients['example-app']->id)->delete();

        $this->redeem('SEASON2027')->assertForbidden();
        $this->assertSame(0, DB::table('application_invite_code_redemptions')->count());
    }

    public function test_redeeming_is_limited_per_actor(): void
    {
        config(['application-invitations.redeem_per_actor_per_minute' => 2]);
        $this->redeem('WRONGCODE1')->assertUnprocessable();
        $this->redeem('WRONGCODE2')->assertUnprocessable();
        $this->redeem('WRONGCODE3')->assertTooManyRequests()->assertJsonPath('error', 'rate_limited')->assertHeader('Retry-After');
    }

    public function test_an_application_sets_adds_to_and_removes_allowances(): void
    {
        app(ApplicationAccessLists::class)->put($this->application->fresh(), ApplicationAccessEntry::PRINCIPAL_ALL_USERS, ApplicationAccessEntry::EFFECT_ALLOW,
            ApplicationAccessEntry::SOURCE_ADMINISTRATOR, verb: ApplicationAccessEntry::VERB_INVITE);
        $this->application->forceFill(['default_invite_allowance' => 2])->save();
        $member = User::factory()->create(['user_role' => 'user', 'subject' => '01JSYNTHETICMEMBERAAAAAAAA']);

        $this->send('/api/application-invite-allowances/list', '{}')->assertOk()
            ->assertJsonPath('in_force', true)->assertJsonPath('default_allowance', 2)->assertJsonCount(0, 'allowances');

        // Added to the default for someone who never had one.
        $this->send('/api/application-invite-allowances/set', '{"subject":"01JSYNTHETICMEMBERAAAAAAAA","remaining":3,"add":true}')->assertOk()
            ->assertJsonPath('allowance', ['subject' => '01JSYNTHETICMEMBERAAAAAAAA', 'remaining' => 5, 'expires_at' => null, 'expired' => false]);
        $this->send('/api/application-invite-allowances/set', '{"subject":"01JSYNTHETICMEMBERAAAAAAAA","remaining":1,"add":true,"expires_at":"2030-01-02T03:04:05Z"}')->assertOk()
            ->assertJsonPath('allowance.remaining', 6)->assertJsonPath('allowance.expires_at', '2030-01-02T03:04:05Z');
        $this->send('/api/application-invite-allowances/set', '{"subject":"01JSYNTHETICMEMBERAAAAAAAA","remaining":4}')->assertOk()
            ->assertJsonPath('allowance.remaining', 4)->assertJsonPath('allowance.expires_at', null);
        $allowance = ApplicationInviteAllowance::query()->where('subject', $member->id)->sole();
        $this->assertSame((int) $this->actor->id, $allowance->issued_by);
        $this->assertSame('application', AuthAuditLog::query()->where('event', AccessListAdministration::EVENT_ALLOWANCE_SET)->latest('id')->first()->metadata['via']);

        // A lapsed allowance adds from nothing.
        $allowance->forceFill(['expires_at' => now()->subDay()])->save();
        $this->send('/api/application-invite-allowances/set', '{"subject":"01JSYNTHETICMEMBERAAAAAAAA","remaining":2,"add":true}')->assertOk()
            ->assertJsonPath('allowance.remaining', 2);

        $this->send('/api/application-invite-allowances/list', '{}')->assertOk()->assertJsonPath('allowances.0.subject', '01JSYNTHETICMEMBERAAAAAAAA');
        $this->send('/api/application-invite-allowances/list', '{}', 'other-app')->assertOk()->assertJsonCount(0, 'allowances');

        $this->send('/api/application-invite-allowances/set', '{"subject":"nobody","remaining":1}')->assertNotFound()->assertJsonPath('error', 'subject_not_found');
        $this->send('/api/application-invite-allowances/set', '{"subject":"01JSYNTHETICMEMBERAAAAAAAA","remaining":-1}')->assertUnprocessable();
        $this->send('/api/application-invite-allowances/set', '{"subject":"01JSYNTHETICMEMBERAAAAAAAA","remaining":1,"extra":true}')->assertUnprocessable();

        $this->send('/api/application-invite-allowances/remove', '{"subject":"01JSYNTHETICMEMBERAAAAAAAA"}')->assertOk()->assertJsonPath('removed', true);
        $this->send('/api/application-invite-allowances/remove', '{"subject":"01JSYNTHETICMEMBERAAAAAAAA"}')->assertOk()->assertJsonPath('removed', false);
        $this->assertSame(0, ApplicationInviteAllowance::query()->count());
    }

    public function test_an_allowance_set_by_the_application_is_what_its_invitations_spend(): void
    {
        $this->assertTrue(AccessInvitationService::mailDelivers());
        app(ApplicationAccessLists::class)->put($this->application->fresh(), ApplicationAccessEntry::PRINCIPAL_ALL_USERS, ApplicationAccessEntry::EFFECT_ALLOW,
            ApplicationAccessEntry::SOURCE_ADMINISTRATOR, verb: ApplicationAccessEntry::VERB_INVITE);
        $this->send('/api/application-invite-allowances/set', json_encode(['subject' => $this->actor->providerSubject(), 'remaining' => 1]))->assertOk();

        $this->send('/api/application-invitations', '{"email":"first@example.test"}')->assertCreated();
        $this->send('/api/application-invitations', '{"email":"second@example.test"}')->assertForbidden()->assertJsonPath('error', 'invite_allowance_spent');
    }

    private function createCode(string $body, string $application = 'example-app'): int
    {
        return (int) $this->send('/api/application-invite-codes', $body, $application)->assertCreated()->json('code.id');
    }

    private function redeem(string $code): TestResponse
    {
        return $this->send('/api/application-invite-codes/redeem', json_encode(['code' => $code]));
    }
}
