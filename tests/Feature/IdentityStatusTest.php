<?php

namespace Tests\Feature;

use BWH\AuthManager\Http\Controllers\OAuthUserController;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Laravel\Passport\AccessToken;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\TransientToken;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Tests\TestCase;

class IdentityStatusTest extends TestCase
{
    use RefreshDatabase;

    private const ENDPOINT = '/api/reconciliation/identity-status';

    public function test_provider_authority_requires_explicit_client_opt_in_and_tracks_current_role_and_grant(): void
    {
        [$client, $secret] = $this->client();
        [$other, $otherSecret] = $this->client();
        $user = User::factory()->create(['user_role' => 'user,admin']);
        foreach ([$client, $other] as $granted) {
            app(OAuthClientGrantService::class)->grant((string) $user->id, (string) $granted->id);
        }
        $body = ['subject' => $user->providerSubject()];
        $this->withBasicAuth((string) $client->id, $secret)->postJson(self::ENDPOINT, $body)->assertOk()->assertJsonMissingPath('provider_administrator');
        config(['auth-manager.reconciliation.provider_authority_clients' => [(string) $client->id]]);
        $this->postJson(self::ENDPOINT, $body)->assertOk()->assertJsonPath('provider_administrator', true)->assertJsonMissingPath('email')->assertJsonMissingPath('name');
        $this->withBasicAuth((string) $other->id, $otherSecret)->postJson(self::ENDPOINT, $body)->assertOk()->assertJsonMissingPath('provider_administrator');
        $user->forceFill(['user_role' => 'user'])->save();
        $this->withBasicAuth((string) $client->id, $secret)->postJson(self::ENDPOINT, $body)->assertOk()->assertJsonPath('provider_administrator', false);
        $user->forceFill(['user_role' => 'user,admin'])->save();
        app(OAuthClientGrantService::class)->revoke((string) $user->id, (string) $client->id);
        $this->postJson(self::ENDPOINT, $body)->assertOk()->assertJsonPath('active', false)->assertJsonMissingPath('provider_administrator');
        app(OAuthClientGrantService::class)->grant((string) $user->id, (string) $client->id);
        $user->forceFill(['disabled_at' => now()])->save();
        $this->postJson(self::ENDPOINT, $body)->assertOk()->assertJsonPath('active', false)->assertJsonMissingPath('provider_administrator');
    }

    private function client(): array
    {
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Example Application', ['https://app.example.test/oauth/callback']);

        return [$client, $client->plainSecret];
    }

    public function test_status_is_visible_only_to_a_current_granted_confidential_client_and_never_discloses_profile_data(): void
    {
        [$client, $secret] = $this->client();
        [$other] = $this->client();
        $user = User::factory()->create(['name' => 'Example Person', 'email' => 'person@example.test', 'user_role' => 'user', 'credential_version' => 4]);
        app(OAuthClientGrantService::class)->grant((string) $user->id, (string) $other->id);
        $inactive = ['contract_version' => 1, 'active' => false, 'recovery_epoch' => 1];
        foreach ([(string) $user->id, 'unknown-subject'] as $subject) {
            $this->withBasicAuth((string) $client->id, $secret)->postJson(self::ENDPOINT, ['subject' => $subject])->assertOk()->assertExactJson($inactive)->assertHeader('Cache-Control', 'no-store, private');
        }
        app(OAuthClientGrantService::class)->grant((string) $user->id, (string) $client->id);
        // A grant authorizes the client to learn liveness and generation, never profile data:
        // grants were backfilled to every client and subjects are sequential, so name/email
        // here would let one client secret enumerate the directory.
        $this->postJson(self::ENDPOINT, ['subject' => (string) $user->id])->assertOk()->assertExactJson([
            'contract_version' => 1, 'active' => true, 'subject' => (string) $user->id, 'credential_version' => 4, 'recovery_epoch' => 1,
        ])->assertHeader('Cache-Control', 'no-store, private')->assertJsonMissingPath('name')->assertJsonMissingPath('email');
        foreach (['0'.$user->id, $user->id.'suffix', ' '.$user->id.' '] as $subject) {
            $this->postJson(self::ENDPOINT, ['subject' => $subject])->assertOk()->assertExactJson($inactive);
        }
    }

    public function test_revalidation_reads_current_version_status_grant_and_deletion(): void
    {
        [$client, $secret] = $this->client();
        $user = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $user->id, (string) $client->id);
        $this->withBasicAuth((string) $client->id, $secret);
        $payload = ['subject' => (string) $user->id];
        $this->postJson(self::ENDPOINT, $payload)->assertJsonPath('credential_version', 0);
        $user->forceFill(['credential_version' => 1])->save();
        $this->postJson(self::ENDPOINT, $payload)->assertJsonPath('credential_version', 1);
        $user->update(['disabled_at' => now()]);
        $this->postJson(self::ENDPOINT, $payload)->assertExactJson(['contract_version' => 1, 'active' => false, 'recovery_epoch' => 1]);
        $user->update(['disabled_at' => null]);
        app(OAuthClientGrantService::class)->revoke((string) $user->id, (string) $client->id);
        $this->postJson(self::ENDPOINT, $payload)->assertExactJson(['contract_version' => 1, 'active' => false, 'recovery_epoch' => 1]);
        app(OAuthClientGrantService::class)->grant((string) $user->id, (string) $client->id);
        $user->delete();
        $this->postJson(self::ENDPOINT, $payload)->assertExactJson(['contract_version' => 1, 'active' => false, 'recovery_epoch' => 1]);
    }

    public function test_invalid_revoked_public_and_dynamic_clients_cannot_read_status(): void
    {
        [$client, $secret] = $this->client();
        $user = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $user->id, (string) $client->id);
        $body = ['subject' => (string) $user->id];
        $this->postJson(self::ENDPOINT, $body)->assertUnauthorized();
        $this->withBasicAuth((string) $client->id, 'wrong-secret')->postJson(self::ENDPOINT, $body)->assertUnauthorized();
        $client->forceFill(['revoked' => true])->save();
        $this->withBasicAuth((string) $client->id, $secret)->postJson(self::ENDPOINT, $body)->assertUnauthorized();
        $client->forceFill(['revoked' => false, 'dynamically_registered_at' => now()])->save();
        config(['auth-manager.profile' => 'resource', 'auth-manager.dynamic_client_registration' => true]);
        $this->postJson(self::ENDPOINT, $body)->assertUnauthorized()->assertHeader('Cache-Control', 'no-store, private');
        $public = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Public Example', ['https://public.example.test/callback'], false);
        $this->withBasicAuth((string) $public->id, 'anything')->postJson(self::ENDPOINT, $body)->assertUnauthorized();
    }

    public function test_subject_validation_and_throttling_are_bounded(): void
    {
        [$client, $secret] = $this->client();
        $this->withBasicAuth((string) $client->id, $secret);
        foreach ([[], ['subject' => 1], ['subject' => ['invalid']], ['subject' => str_repeat('x', 256)]] as $body) {
            $this->postJson(self::ENDPOINT, $body)->assertUnprocessable()->assertHeader('Cache-Control', 'no-store, private');
        }
        config(['auth-manager.reconciliation.status_per_client_per_minute' => 10]);
        for ($i = 0; $i < 6; $i++) {
            $this->postJson(self::ENDPOINT, ['subject' => 'unknown'])->assertOk();
        }
        $this->postJson(self::ENDPOINT, ['subject' => 'unknown'])->assertTooManyRequests()->assertHeader('Cache-Control', 'no-store, private');
    }

    public function test_each_client_has_its_own_status_budget_behind_a_shared_ip(): void
    {
        config(['auth-manager.reconciliation.status_per_client_per_minute' => 3]);
        [$busy, $busySecret] = $this->client();
        [$quiet, $quietSecret] = $this->client();

        for ($i = 0; $i < 3; $i++) {
            $this->withBasicAuth((string) $busy->id, $busySecret)->postJson(self::ENDPOINT, ['subject' => 'unknown'])->assertOk();
        }
        $this->withBasicAuth((string) $busy->id, $busySecret)->postJson(self::ENDPOINT, ['subject' => 'unknown'])->assertTooManyRequests();

        $this->withBasicAuth((string) $quiet->id, $quietSecret)->postJson(self::ENDPOINT, ['subject' => 'unknown'])->assertOk();
    }

    public function test_a_tombstone_backlog_does_not_spend_a_clients_status_budget(): void
    {
        config([
            'auth-manager.reconciliation.status_per_client_per_minute' => 2,
            'auth-manager.reconciliation.tombstones_per_client_per_minute' => 2,
        ]);
        [$client, $secret] = $this->client();
        $this->withBasicAuth((string) $client->id, $secret);

        for ($i = 0; $i < 2; $i++) {
            $this->getJson('/api/reconciliation/identity-tombstones')->assertSuccessful();
        }
        $this->getJson('/api/reconciliation/identity-tombstones')->assertTooManyRequests();

        $this->postJson(self::ENDPOINT, ['subject' => 'unknown'])->assertOk();
    }

    public function test_unauthenticated_traffic_is_bounded_per_ip_before_any_client_is_checked(): void
    {
        config(['auth-manager.reconciliation.per_ip_per_minute' => 3]);

        for ($i = 0; $i < 3; $i++) {
            $this->withBasicAuth('not-a-client', 'wrong')->postJson(self::ENDPOINT, ['subject' => 'unknown'])->assertUnauthorized();
        }
        $this->withBasicAuth('not-a-client', 'wrong')->postJson(self::ENDPOINT, ['subject' => 'unknown'])->assertTooManyRequests();
    }

    public function test_the_default_budgets_leave_room_for_consumers_sharing_an_egress_ip(): void
    {
        $this->assertGreaterThan(60, config('auth-manager.reconciliation.per_ip_per_minute'));
        $this->assertGreaterThanOrEqual(60, config('auth-manager.reconciliation.status_per_client_per_minute'));
        $this->assertGreaterThanOrEqual(30, config('auth-manager.reconciliation.tombstones_per_client_per_minute'), 'A tombstone consumer polls at 30 requests a minute by default.');
    }

    public function test_oauth_identity_exposes_generation_but_never_disabled_identity(): void
    {
        $user = User::factory()->create(['user_role' => 'user', 'credential_version' => 3]);
        $this->attachToken($user, 3);
        $request = Request::create('/api/oauth/user');
        $request->setUserResolver(fn (): User => $user);
        $response = app(OAuthUserController::class)($request);
        $this->assertSame(3, $response->getData(true)['credential_version']);
        $user->update(['disabled_at' => now()]);
        $this->expectException(HttpException::class);
        app(OAuthUserController::class)($request);
    }

    public function test_noncanonical_subjects_never_reach_bigint_queries(): void
    {
        [$client, $secret] = $this->client();
        $this->withBasicAuth((string) $client->id, $secret);
        $subjectQueries = [];
        DB::listen(static function ($query) use (&$subjectQueries): void {
            if (str_contains($query->sql, 'oauth_client_grants') || str_contains($query->sql, '"users"')) {
                $subjectQueries[] = $query->sql;
            }
        });
        foreach (['unknown-subject', '01', '0', '-1', '1.0', ' 1 ', '9223372036854775808', str_repeat('9', 255), str_repeat('x', 65)] as $subject) {
            $this->postJson(self::ENDPOINT, ['subject' => $subject])->assertOk()->assertExactJson(['contract_version' => 1, 'active' => false, 'recovery_epoch' => 1]);
        }
        $this->assertSame([], $subjectQueries);

        // An opaque subject, including one that reads as a number elsewhere ('1e0'), is looked up
        // by the text subject column only, never by the bigint id.
        foreach (['1suffix', '1e0'] as $subject) {
            $this->postJson(self::ENDPOINT, ['subject' => $subject])->assertOk()->assertExactJson(['contract_version' => 1, 'active' => false, 'recovery_epoch' => 1]);
        }
        $this->assertNotSame([], $subjectQueries);
        foreach ($subjectQueries as $sql) {
            $this->assertStringNotContainsString('"users"."id"', $sql);
            $this->assertStringNotContainsString('oauth_client_grants', $sql);
        }
    }

    public function test_identity_requires_the_read_scope_before_returning_claims(): void
    {
        $user = User::factory()->create(['user_role' => 'user', 'credential_version' => 3]);
        $this->attachToken($user, 3, []);
        $request = Request::create('/api/oauth/user');
        $request->setUserResolver(fn (): User => $user);

        try {
            app(OAuthUserController::class)($request);
            $this->fail('Expected identity access to be denied.');
        } catch (HttpException $exception) {
            $this->assertSame(403, $exception->getStatusCode());
        }
    }

    /** @param list<string> $scopes */
    private function attachToken(User $user, int $generation, array $scopes = ['identity:read']): void
    {
        [$client] = $this->client();
        DB::table('oauth_access_tokens')->insert([
            'id' => 'synthetic-access-token', 'user_id' => $user->id, 'client_id' => $client->id,
            'scopes' => json_encode($scopes, JSON_THROW_ON_ERROR), 'revoked' => false, 'credential_version' => $generation,
        ]);
        $user->withAccessToken(new AccessToken(['oauth_scopes' => $scopes, 'oauth_access_token_id' => 'synthetic-access-token', 'oauth_client_id' => (string) $client->id, 'oauth_user_id' => (string) $user->id]));
    }

    public function test_identity_never_adopts_a_generation_newer_than_the_authenticated_token(): void
    {
        $user = User::factory()->create(['user_role' => 'user', 'credential_version' => 3]);
        $this->attachToken($user, 3);
        $request = Request::create('/api/oauth/user');
        $request->setUserResolver(fn (): User => $user);
        // Simulate reset after the guard authenticated the token but before the response.
        User::whereKey($user->id)->update(['credential_version' => 4]);
        $this->expectException(HttpException::class);
        app(OAuthUserController::class)($request);
    }

    public function test_revoked_and_transient_tokens_cannot_supply_a_login_generation(): void
    {
        $user = User::factory()->create(['user_role' => 'user', 'credential_version' => 3]);
        $this->attachToken($user, 3);
        DB::table('oauth_access_tokens')->where('id', 'synthetic-access-token')->update(['revoked' => true]);
        $request = Request::create('/api/oauth/user');
        $request->setUserResolver(fn (): User => $user);
        try {
            app(OAuthUserController::class)($request);
            $this->fail('A revoked credential must not establish a generation baseline.');
        } catch (HttpException $exception) {
            $this->assertSame(401, $exception->getStatusCode());
        }
        $user->withAccessToken(new TransientToken);
        $this->expectException(HttpException::class);
        app(OAuthUserController::class)($request);
    }
}
