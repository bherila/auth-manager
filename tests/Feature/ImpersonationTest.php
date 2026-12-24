<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Mail\ImpersonationNoticeMail;
use BWH\AuthManager\Models\ProviderImpersonation;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Impersonation\Impersonations;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Passport;
use Tests\TestCase;

/** auth-manager#174: provider-issued "view as" for relying applications. */
final class ImpersonationTest extends TestCase
{
    use RefreshDatabase;
    use RequiresFederatedSignIn;

    private const CALLBACK = 'https://app.example.test/oauth/callback';

    private const LAUNCH = 'https://app.example.test/oauth/redirect';

    private const STATUS = '/api/reconciliation/identity-status';

    private const REASON = 'Reproducing a reported display problem';

    private string $keyDirectory;

    private User $actor;

    private User $target;

    private Client $client;

    private string $secret;

    private RegisteredApplication $application;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Mail::fake();
        config()->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
        $this->keyDirectory = storage_path('framework/testing/oauth-'.Str::uuid());
        File::ensureDirectoryExists($this->keyDirectory, 0700);
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key, $privateKey);
        File::put($this->keyDirectory.'/oauth-private.key', $privateKey);
        File::put($this->keyDirectory.'/oauth-public.key', openssl_pkey_get_details($key)['key']);
        chmod($this->keyDirectory.'/oauth-private.key', 0600);
        chmod($this->keyDirectory.'/oauth-public.key', 0600);
        Passport::loadKeysFrom($this->keyDirectory);

        config(['auth-manager.impersonation.applications' => ['example-app']]);
        $this->client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Example Application', [self::CALLBACK]);
        $this->secret = (string) $this->client->plain_secret;
        $this->application = RegisteredApplication::create(['key' => 'example-app', 'name' => 'Example Application', 'launch_url' => self::LAUNCH, 'enabled' => true]);
        $this->application->clients()->attach($this->client->getKey());
        $this->actor = $this->person('Synthetic Support', 'support@example.test', 'user,admin,impersonate:example-app');
        $this->target = $this->person('Synthetic Member', 'member@example.test', 'user');
    }

    protected function tearDown(): void
    {
        File::deleteDirectory($this->keyDirectory);
        Carbon::setTestNow();
        parent::tearDown();
    }

    public function test_it_is_off_unless_the_instance_lists_the_application(): void
    {
        config(['auth-manager.impersonation.applications' => []]);

        $this->confirmed($this->actor)->getJson($this->adminUrl())->assertOk()->assertJson(['enabled' => false, 'options' => []]);
        $this->start()->assertForbidden()->assertJsonPath('error', 'application_not_enabled');
        $this->assertRefusalAudited('application_not_enabled');
        $this->assertSame(0, ProviderImpersonation::query()->count());
    }

    public function test_only_the_exact_impersonate_role_permits_it(): void
    {
        foreach (['user,admin', 'user,admin,access-manage:example-app,access-manage:*', 'user,admin,impersonate:other-app'] as $roles) {
            $this->actor->forceFill(['user_role' => $roles])->save();
            $this->confirmed($this->actor)->getJson($this->adminUrl())->assertOk()->assertJsonPath('options', []);
            $this->start()->assertForbidden()->assertJsonPath('error', 'not_permitted');
        }
        $this->assertRefusalAudited('not_permitted');
        $this->assertSame(0, ProviderImpersonation::query()->count());
    }

    public function test_the_role_command_grants_it_for_one_application_only(): void
    {
        $person = $this->person('Synthetic Operator', 'operator@example.test', 'user');

        $this->artisan('auth-manager:user-roles', ['user' => (string) $person->id, '--add' => ['impersonate:*']])->assertExitCode(2);
        $this->artisan('auth-manager:user-roles', ['user' => (string) $person->id, '--add' => ['impersonate']])->assertExitCode(2);
        $this->artisan('auth-manager:user-roles', ['user' => (string) $person->id, '--add' => ['impersonate:example-app']])->assertSuccessful();

        $this->assertTrue($person->fresh()->hasRole('impersonate:example-app'));
    }

    public function test_it_needs_recent_authentication(): void
    {
        // No proof at all, an administration proof just now (a password or an upstream sign-in), and
        // an emailed code just now.
        $this->actingAs($this->actor)->withSession([EnsureCredentialVersion::SESSION_KEY => 0]);
        $this->startWithoutConfirming()->assertForbidden()->assertJsonPath('error', FreshSignIn::REQUIRED)->assertJsonPath('purpose', FreshSignIn::VIEW_AS)->assertJsonPath('refusal', 'recent_authentication_required');

        $this->withSession([ProviderAdministrators::CONFIRMATION_KEY => [
            'user_id' => (string) $this->actor->id, 'credential_version' => 0, 'authenticated_at' => now()->timestamp,
        ]]);
        $this->startWithoutConfirming()->assertForbidden()->assertJsonPath('error', FreshSignIn::REQUIRED)->assertJsonPath('purpose', FreshSignIn::VIEW_AS)->assertJsonPath('refusal', 'recent_authentication_required');

        $this->withSession([ProviderAdministrators::CONFIRMATION_KEY => null, AuthenticationContext::SESSION_KEY => [
            'user_id' => (string) $this->actor->id, 'auth_time' => now()->timestamp, 'amr' => ['otp'], 'acr' => AuthenticationRequirement::ACR_SINGLE,
        ]]);
        $this->startWithoutConfirming()->assertForbidden()->assertJsonPath('error', FreshSignIn::REQUIRED)->assertJsonPath('purpose', FreshSignIn::VIEW_AS)->assertJsonPath('refusal', 'recent_authentication_required');
        $this->assertRefusalAudited('recent_authentication_required');

        // A passkey presented with user verification counts, until the window runs out.
        $this->withSession([AuthenticationContext::SESSION_KEY => [
            'user_id' => (string) $this->actor->id, 'auth_time' => now()->timestamp, 'amr' => ['hwk'], 'acr' => AuthenticationRequirement::ACR_PHISHING_RESISTANT,
        ]]);
        $this->startWithoutConfirming()->assertCreated();
        $this->travel(FreshSignIn::seconds() + 1)->seconds();
        $this->startWithoutConfirming()->assertForbidden()->assertJsonPath('error', FreshSignIn::REQUIRED)->assertJsonPath('purpose', FreshSignIn::VIEW_AS)->assertJsonPath('refusal', 'recent_authentication_required');
    }

    public function test_the_target_must_be_another_active_granted_person_who_is_not_an_administrator(): void
    {
        $this->target->forceFill(['user_role' => 'user,admin'])->save();
        $this->confirmed($this->actor)->getJson($this->adminUrl())->assertJsonPath('options', []);
        $this->start()->assertForbidden()->assertJsonPath('error', 'target_administrator');
        config(['auth-manager.impersonation.allow_admin_targets' => true]);
        $this->confirmed($this->actor)->getJson($this->adminUrl())->assertJsonPath('options.0.key', 'example-app');
        config(['auth-manager.impersonation.allow_admin_targets' => false]);
        $this->target->forceFill(['user_role' => 'user'])->save();

        $this->confirmed($this->actor)->postJson("/api/admin/users/{$this->actor->id}/impersonations", ['application' => 'example-app', 'reason' => self::REASON])
            ->assertForbidden()->assertJsonPath('error', 'self');

        app(OAuthClientGrantService::class)->revoke((string) $this->target->id, (string) $this->client->getKey());
        $this->start()->assertForbidden()->assertJsonPath('error', 'target_not_granted');
        app(OAuthClientGrantService::class)->grant((string) $this->target->id, (string) $this->client->getKey());

        $this->target->forceFill(['disabled_at' => now()])->save();
        $this->start()->assertForbidden()->assertJsonPath('error', 'target_inactive');
        $this->target->forceFill(['disabled_at' => null])->save();

        app(OAuthClientGrantService::class)->revoke((string) $this->actor->id, (string) $this->client->getKey());
        $this->start()->assertForbidden()->assertJsonPath('error', 'actor_not_granted');

        foreach (['target_administrator', 'self', 'target_not_granted', 'target_inactive', 'actor_not_granted'] as $refusal) {
            $this->assertRefusalAudited($refusal);
        }
        $this->assertSame(0, ProviderImpersonation::query()->count());
    }

    public function test_a_reason_of_ten_to_five_hundred_characters_is_required(): void
    {
        foreach (['', 'too short', str_repeat('r', Impersonations::REASON_MAX + 1), '          short    '] as $reason) {
            $this->confirmed($this->actor)->postJson($this->adminUrl(), ['application' => 'example-app', 'reason' => $reason])->assertUnprocessable();
        }
        $this->assertSame(0, ProviderImpersonation::query()->count());
    }

    public function test_starting_records_audits_notifies_and_opens_the_launch_url_with_a_one_time_handle(): void
    {
        $this->confirmed($this->actor)->getJson($this->adminUrl())->assertOk()
            ->assertJson(['enabled' => true, 'options' => [['key' => 'example-app', 'name' => 'Example Application']], 'running' => []]);

        $launch = $this->start()->assertCreated()->json('redirect');

        $this->assertStringStartsWith(self::LAUNCH.'?impersonation=', $launch);
        $impersonation = ProviderImpersonation::query()->sole();
        $handle = $this->handle($launch);
        $this->assertSame(hash('sha256', $handle), $impersonation->launch_handle_hash);
        $this->assertStringNotContainsString($impersonation->public_id, $launch);
        $this->assertSame(now()->timestamp + 15 * 60, $impersonation->expires_at);
        $this->assertSame(now()->timestamp + Impersonations::HANDLE_SECONDS, $impersonation->launch_expires_at);
        $started = AuthAuditLog::query()->where('event', Impersonations::EVENT_STARTED)->sole();
        $this->assertSame($this->target->id, (int) $started->user_id);
        $this->assertSame($this->actor->id, (int) $started->acting_user_id);
        $this->assertSame(['impersonation_id' => $impersonation->public_id, 'application' => 'example-app', 'reason' => self::REASON],
            array_intersect_key($started->metadata, array_flip(['impersonation_id', 'application', 'reason'])));
        Mail::assertSent(ImpersonationNoticeMail::class, fn (ImpersonationNoticeMail $mail): bool => $mail->hasTo('member@example.test')
            && $mail->reason === self::REASON && $mail->applicationName === 'Example Application');
        $this->confirmed($this->actor)->getJson($this->adminUrl())->assertJsonPath('running.0.id', $impersonation->public_id);
    }

    public function test_the_target_is_not_notified_when_the_instance_turns_it_off(): void
    {
        config(['auth-manager.impersonation.notify_target' => false]);

        $this->start()->assertCreated();

        Mail::assertNothingSent();
    }

    public function test_the_whole_flow_issues_a_short_lived_identity_only_token_with_act_and_no_refresh_token(): void
    {
        $handle = $this->handle($this->start()->json('redirect'));

        $query = $this->callbackQuery($this->authorize($handle));
        $tokens = $this->exchange($query['code'])->assertOk();

        $this->assertArrayNotHasKey('refresh_token', $tokens->json());
        $this->assertLessThanOrEqual(300, $tokens->json('expires_in'));
        $this->assertSame(0, DB::table('oauth_refresh_tokens')->count());
        $token = DB::table('oauth_access_tokens')->sole();
        $this->assertSame((string) $this->target->id, (string) $token->user_id);
        $this->assertSame([Impersonations::SCOPE], json_decode((string) $token->scopes, true));
        $impersonation = ProviderImpersonation::query()->sole();
        $this->identity($tokens->json('access_token'))->assertOk()
            ->assertJsonPath('sub', $this->target->providerSubject())
            ->assertJsonPath('email', 'member@example.test')
            ->assertJsonPath('act', ['sub' => $this->actor->providerSubject(), 'name' => 'Synthetic Support'])
            ->assertJsonPath('impersonation', ['id' => $impersonation->public_id, 'expires_at' => $impersonation->expiresAtIso(), 'reason' => self::REASON])
            ->assertJsonPath('apps', []);
        // Nothing that would outlive it, even when the application asks for a profile refresh.
        Auth::forgetGuards();
        $this->assertArrayNotHasKey('profile_refresh', $this->withToken($tokens->json('access_token'))
            ->getJson('/api/oauth/user?profile_refresh=1')->assertOk()->json());
        // The actor did not sign in to the application as themself.
        $this->assertSame(0, AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_LOGIN_SUCCEEDED)->where('user_id', $this->actor->id)->count());
    }

    public function test_the_application_s_minimum_sign_in_is_met_by_the_administrator_s_own(): void
    {
        RegisteredApplication::query()->update(['minimum_sign_in' => 'phishing-resistant']);

        $code = $this->callbackQuery($this->authorize($this->handle($this->start()->json('redirect'))))['code'];

        $this->exchange($code)->assertOk();
    }

    public function test_an_ordinary_sign_in_carries_no_act(): void
    {
        $query = $this->callbackQuery($this->actingAs($this->target)->withSession([EnsureCredentialVersion::SESSION_KEY => 0])->get($this->authorizeUrl(['scope' => 'identity:read'])));
        $tokens = $this->exchange($query['code'])->assertOk();

        $this->assertArrayHasKey('refresh_token', $tokens->json());
        $this->identity($tokens->json('access_token'))->assertOk()->assertJsonMissingPath('act')->assertJsonMissingPath('impersonation');
    }

    public function test_the_handle_and_the_code_are_single_use(): void
    {
        $handle = $this->handle($this->start()->json('redirect'));
        $code = $this->callbackQuery($this->authorize($handle))['code'];

        $this->assertDenied($this->authorize($handle));
        $this->assertRefusalAudited('handle_used');
        $this->exchange($code)->assertOk();
        $this->exchange($code)->assertStatus(400);
        $this->assertSame(1, DB::table('oauth_access_tokens')->count());
    }

    public function test_an_expired_or_unknown_handle_is_refused(): void
    {
        $handle = $this->handle($this->start()->json('redirect'));

        Carbon::setTestNow(now()->addSeconds(Impersonations::HANDLE_SECONDS + 1));
        $this->assertDenied($this->authorize($handle));
        $this->assertRefusalAudited('handle_expired');

        $this->assertDenied($this->authorize(str_repeat('A', 48)));
        $this->assertRefusalAudited('handle_unknown');
        $this->assertSame(0, DB::table('oauth_auth_codes')->count());
    }

    public function test_another_client_or_another_signed_in_person_cannot_use_the_handle(): void
    {
        $other = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Other Application', ['https://other.example.test/callback']);
        app(OAuthClientGrantService::class)->grant((string) $this->actor->id, (string) $other->getKey());
        $colleague = $this->person('Synthetic Colleague', 'colleague@example.test', 'user,admin,impersonate:example-app');
        $handle = $this->handle($this->start()->json('redirect'));

        $this->assertDenied($this->actingAs($colleague)->withSession([EnsureCredentialVersion::SESSION_KEY => 0])->get($this->authorizeUrl(['impersonation' => $handle])));
        $this->assertRefusalAudited('wrong_actor');

        $response = $this->actingAs($this->actor)->get($this->authorizeUrl(['impersonation' => $handle], $other, 'https://other.example.test/callback'));
        $this->assertStringStartsWith('https://other.example.test/callback?', (string) $response->headers->get('Location'));
        $this->assertStringContainsString('error=access_denied', (string) $response->headers->get('Location'));
        $this->assertRefusalAudited('wrong_client');
        $this->assertSame(0, DB::table('oauth_auth_codes')->count());
    }

    public function test_pkce_and_the_identity_scope_are_required(): void
    {
        $handle = $this->handle($this->start()->json('redirect'));
        $this->assertDenied($this->actingAs($this->actor)->get($this->authorizeUrl(['impersonation' => $handle, 'code_challenge' => null, 'code_challenge_method' => null])));
        $this->assertRefusalAudited('pkce_required');

        config(['auth-manager.scopes' => ['identity:read' => 'Read', 'offers:read' => 'Read offers']]);
        Passport::tokensCan(config('auth-manager.scopes'));
        $handle = $this->handle($this->start()->json('redirect'));
        $this->assertDenied($this->authorize($handle, ['scope' => 'identity:read offers:read']));
        $this->assertRefusalAudited('scope_not_allowed');
        $this->assertSame(0, DB::table('oauth_auth_codes')->count());
    }

    public function test_a_refresh_attempt_is_refused(): void
    {
        $tokens = $this->exchange($this->callbackQuery($this->authorize($this->handle($this->start()->json('redirect'))))['code']);

        $this->assertNull($tokens->json('refresh_token'));
        $this->assertSame(0, DB::table('oauth_refresh_tokens')->count());

        // There is nothing to refresh with: the access token itself is not a refresh token.
        $refused = $this->postJson('/oauth/token', [
            'grant_type' => 'refresh_token', 'client_id' => (string) $this->client->getKey(), 'client_secret' => $this->secret,
            'refresh_token' => (string) $tokens->json('access_token'),
        ]);
        $this->assertContains($refused->getStatusCode(), [400, 401]);
        $this->assertNull($refused->json('access_token'));
        $this->assertSame(1, DB::table('oauth_access_tokens')->count());
    }

    public function test_the_status_answers_for_both_people_and_ends_when_the_target_is_disabled_mid_session(): void
    {
        $tokens = $this->running();
        $impersonation = ProviderImpersonation::query()->sole();

        $this->identityStatus($impersonation)->assertOk()->assertJson([
            'active' => true, 'subject' => $this->target->providerSubject(),
            'impersonation' => ['id' => $impersonation->public_id, 'expires_at' => $impersonation->expiresAtIso(),
                'actor' => ['subject' => $this->actor->providerSubject(), 'credential_version' => 0]],
        ]);
        $this->identityStatus(null)->assertOk()->assertJsonPath('active', true)->assertJsonMissingPath('impersonation');

        $this->target->forceFill(['disabled_at' => now()])->save();

        $this->identityStatus($impersonation)->assertOk()->assertJsonPath('active', false);
        $this->identity($tokens->json('access_token'))->assertUnauthorized();
    }

    public function test_the_status_ends_it_when_the_actor_is_disabled_reset_or_loses_the_role(): void
    {
        foreach ([
            ['disabled_at' => now()],
            ['credential_version' => 1],
            ['user_role' => 'user,admin'],
        ] as $change) {
            Auth::forgetGuards();
            $this->actor->forceFill(['user_role' => 'user,admin,impersonate:example-app', 'disabled_at' => null, 'credential_version' => 0])->save();
            ProviderImpersonation::query()->delete();
            $tokens = $this->running();
            $impersonation = ProviderImpersonation::query()->sole();
            $this->identityStatus($impersonation)->assertJsonPath('active', true);

            $this->actor->forceFill($change)->save();

            $this->identityStatus($impersonation)->assertJsonPath('active', false);
            $this->identity($tokens->json('access_token'))->assertUnauthorized();
        }
    }

    /** As IdentityTombstonePurger removes a deleted person once every consumer has acknowledged it. */
    public function test_purging_the_actor_keeps_the_record_and_refuses_its_credentials(): void
    {
        $this->assertDeletionRefusesTheCredentials(fn () => $this->actor->forceDelete());
    }

    public function test_deleting_the_application_keeps_the_record_and_refuses_its_credentials(): void
    {
        $this->assertDeletionRefusesTheCredentials(fn () => $this->application->delete());
    }

    public function test_the_application_being_switched_off_ends_it(): void
    {
        $this->running();
        $impersonation = ProviderImpersonation::query()->sole();

        config(['auth-manager.impersonation.applications' => []]);

        $this->identityStatus($impersonation)->assertJsonPath('active', false);
    }

    public function test_the_deadline_is_exact_to_the_second(): void
    {
        $this->running();
        $impersonation = ProviderImpersonation::query()->sole();

        Carbon::setTestNow(Carbon::createFromTimestamp($impersonation->expires_at - 1));
        $this->identityStatus($impersonation)->assertJsonPath('active', true);
        $this->assertSame(0, AuthAuditLog::query()->where('event', Impersonations::EVENT_EXPIRED)->count());

        Carbon::setTestNow(Carbon::createFromTimestamp($impersonation->expires_at + 1));
        $this->identityStatus($impersonation)->assertJsonPath('active', false);
        $this->identityStatus($impersonation)->assertJsonPath('active', false);
        $this->assertSame(1, AuthAuditLog::query()->where('event', Impersonations::EVENT_EXPIRED)->count());
        $this->assertSame(ProviderImpersonation::END_EXPIRED, $impersonation->fresh()->end_reason);
    }

    public function test_the_expiry_command_records_each_expiry_once_and_revokes_its_token(): void
    {
        $this->running();
        $impersonation = ProviderImpersonation::query()->sole();

        $this->artisan('auth-manager:impersonations-expire')->assertSuccessful();
        $this->assertNull($impersonation->fresh()->ended_at);

        Carbon::setTestNow(Carbon::createFromTimestamp($impersonation->expires_at));
        $this->artisan('auth-manager:impersonations-expire')->assertSuccessful();
        $this->artisan('auth-manager:impersonations-expire')->assertSuccessful();

        $this->assertSame(1, AuthAuditLog::query()->where('event', Impersonations::EVENT_EXPIRED)->count());
        $this->assertTrue((bool) DB::table('oauth_access_tokens')->value('revoked'));
    }

    public function test_ending_it_from_the_application_keeps_the_actor_signed_in_here(): void
    {
        $tokens = $this->running();
        $impersonation = ProviderImpersonation::query()->sole();

        $this->actingAs($this->actor)->get('/oauth/end-session?'.http_build_query(['client_id' => (string) $this->client->getKey(), 'impersonation' => $impersonation->public_id]))
            ->assertRedirect(route('auth-manager.admin.users', ['subject' => $this->target->providerSubject()]));

        $this->assertAuthenticatedAs($this->actor);
        $this->assertSame(ProviderImpersonation::END_ENDED, $impersonation->fresh()->end_reason);
        $ended = AuthAuditLog::query()->where('event', Impersonations::EVENT_ENDED)->sole();
        $this->assertSame($this->actor->id, (int) $ended->acting_user_id);
        $this->assertSame($impersonation->public_id, $ended->metadata['impersonation_id']);
        $this->assertTrue((bool) DB::table('oauth_access_tokens')->value('revoked'));
        $this->identityStatus($impersonation)->assertJsonPath('active', false);
        $this->identity($tokens->json('access_token'))->assertUnauthorized();

        // Ending it twice records nothing more and still signs no one out.
        $this->actingAs($this->actor)->get('/oauth/end-session?impersonation='.$impersonation->public_id)->assertRedirect(route('auth-manager.home'));
        $this->assertAuthenticatedAs($this->actor);
        $this->assertSame(1, AuthAuditLog::query()->where('event', Impersonations::EVENT_ENDED)->count());
    }

    public function test_an_administrator_can_revoke_it_from_the_targets_page(): void
    {
        $this->running();
        $impersonation = ProviderImpersonation::query()->sole();
        $colleague = $this->person('Synthetic Colleague', 'colleague@example.test', 'user,admin');

        $this->actingAs($colleague)->withSession([EnsureCredentialVersion::SESSION_KEY => 0])
            ->deleteJson($this->adminUrl().'/'.$impersonation->public_id)->assertOk();
        $this->deleteJson($this->adminUrl().'/'.$impersonation->public_id)->assertConflict();

        $revoked = AuthAuditLog::query()->where('event', Impersonations::EVENT_REVOKED)->sole();
        $this->assertSame($colleague->id, (int) $revoked->acting_user_id);
        $this->assertSame($this->actor->id, $revoked->metadata['actor_id']);
        $this->identityStatus($impersonation)->assertJsonPath('active', false);
    }

    public function test_the_status_refuses_another_clients_question(): void
    {
        $this->running();
        $impersonation = ProviderImpersonation::query()->sole();
        $other = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Other Application', ['https://other.example.test/callback']);
        app(OAuthClientGrantService::class)->grant((string) $this->target->id, (string) $other->getKey());

        $this->withBasicAuth((string) $other->getKey(), (string) $other->plain_secret)
            ->postJson(self::STATUS, ['subject' => $this->target->providerSubject(), 'impersonation' => $impersonation->public_id])
            ->assertOk()->assertJsonPath('active', false);
    }

    /** Neither an issued token nor a code not yet exchanged becomes an ordinary sign-in as the target. */
    private function assertDeletionRefusesTheCredentials(callable $delete): void
    {
        $tokens = $this->running();
        $code = $this->callbackQuery($this->authorize($this->handle($this->start()->json('redirect'))))['code'];

        $delete();

        $this->assertSame(2, ProviderImpersonation::query()->count());
        $this->identity($tokens->json('access_token'))->assertUnauthorized();
        $this->assertFalse($this->exchange($code)->isOk());
        $this->assertSame(1, DB::table('oauth_access_tokens')->count());
        $this->assertSame(0, DB::table('oauth_refresh_tokens')->count());
    }

    private function person(string $name, string $email, string $roles): User
    {
        $user = User::factory()->create(['name' => $name, 'email' => $email, 'user_role' => $roles]);
        app(OAuthClientGrantService::class)->grant((string) $user->id, (string) $this->client->getKey());

        return $user;
    }

    private function confirmed(User $actor): static
    {
        return $this->actingAs($actor)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $actor->credential_version,
            AuthenticationContext::SESSION_KEY => [
                'user_id' => (string) $actor->id, 'auth_time' => now()->timestamp, 'amr' => ['hwk'], 'acr' => AuthenticationRequirement::ACR_PHISHING_RESISTANT,
            ],
        ]);
    }

    private function adminUrl(): string
    {
        return "/api/admin/users/{$this->target->id}/impersonations";
    }

    private function start(): TestResponse
    {
        return $this->confirmed($this->actor)->postJson($this->adminUrl(), ['application' => 'example-app', 'reason' => self::REASON]);
    }

    private function startWithoutConfirming(): TestResponse
    {
        return $this->postJson($this->adminUrl(), ['application' => 'example-app', 'reason' => self::REASON]);
    }

    private function handle(string $launch): string
    {
        parse_str((string) parse_url($launch, PHP_URL_QUERY), $query);

        return (string) $query['impersonation'];
    }

    /** @param  array<string, string|null>  $extra */
    private function authorize(string $handle, array $extra = []): TestResponse
    {
        return $this->actingAs($this->actor)->get($this->authorizeUrl(['impersonation' => $handle, ...$extra]));
    }

    /** @param  array<string, string|null>  $extra */
    private function authorizeUrl(array $extra, ?Client $client = null, string $callback = self::CALLBACK): string
    {
        return '/oauth/authorize?'.http_build_query(array_filter([
            'client_id' => (string) ($client ?? $this->client)->getKey(),
            'redirect_uri' => $callback,
            'response_type' => 'code',
            'state' => 'state-value',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', str_repeat('v', 64), true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
            ...$extra,
        ], static fn (?string $value): bool => $value !== null));
    }

    /** @return array<string, string> */
    private function callbackQuery(TestResponse $response): array
    {
        $location = (string) $response->headers->get('Location');
        $this->assertStringStartsWith(self::CALLBACK, $location, "Status {$response->getStatusCode()}: {$location}");
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        $this->assertArrayHasKey('code', $query, $location);

        return $query;
    }

    private function assertDenied(TestResponse $response): void
    {
        $location = (string) $response->headers->get('Location');
        $this->assertStringStartsWith(self::CALLBACK.'?', $location, "Status {$response->getStatusCode()}: {$location}");
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        $this->assertSame('access_denied', $query['error'] ?? null);
        $this->assertSame('state-value', $query['state'] ?? null);
        $this->assertArrayNotHasKey('code', $query);
    }

    private function exchange(string $code): TestResponse
    {
        Auth::forgetGuards();

        return $this->postJson('/oauth/token', [
            'grant_type' => 'authorization_code', 'client_id' => (string) $this->client->getKey(), 'client_secret' => $this->secret,
            'redirect_uri' => self::CALLBACK, 'code' => $code, 'code_verifier' => str_repeat('v', 64),
        ]);
    }

    private function identity(string $token): TestResponse
    {
        Auth::forgetGuards();

        return $this->withToken($token)->getJson('/api/oauth/user');
    }

    private function running(): TestResponse
    {
        return $this->exchange($this->callbackQuery($this->authorize($this->handle($this->start()->json('redirect'))))['code'])->assertOk();
    }

    private function identityStatus(?ProviderImpersonation $impersonation): TestResponse
    {
        Auth::forgetGuards();

        return $this->withBasicAuth((string) $this->client->getKey(), $this->secret)->postJson(self::STATUS, [
            'subject' => $this->target->providerSubject(),
            ...($impersonation === null ? [] : ['impersonation' => $impersonation->public_id]),
        ]);
    }

    private function assertRefusalAudited(string $refusal): void
    {
        $this->assertTrue(AuthAuditLog::query()->where('event', Impersonations::EVENT_REFUSED)->where('reason', $refusal)
            ->where('succeeded', false)->exists(), "No audited refusal: {$refusal}");
    }

    public function test_a_person_who_must_sign_in_through_an_organization_is_never_viewed_as_without_a_current_sign_in(): void
    {
        $this->target->forceFill(['email' => 'member@staff.example.test'])->save();
        $this->requireFederation($this->target);

        $this->start()->assertForbidden();
        $this->assertRefusalAudited('target_inactive');
    }
}
