<?php

namespace Tests\Feature;

use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Passport;
use Tests\Concerns\RunsProviderSchedule;
use Tests\TestCase;

/** Issue #46: a central name/email change reaches a relying application before the next sign-in. */
final class IdentityProfileRefreshTest extends TestCase
{
    use RefreshDatabase;
    use RunsProviderSchedule;

    private const ENDPOINT = '/api/reconciliation/identity-profile';

    private const CALLBACK = 'https://app.example.test/oauth/callback';

    private string $keyDirectory;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Cache::flush();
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
    }

    protected function tearDown(): void
    {
        File::deleteDirectory($this->keyDirectory);
        parent::tearDown();
    }

    public function test_a_sign_in_credential_reads_the_current_profile_without_extending_anything(): void
    {
        // The expiry is computed server-side; a moving clock made the assertion below flake by a second.
        $this->freezeTime();

        [$client, $secret] = $this->client();
        $user = $this->person('Example Person', 'person@example.test', verified: true);

        $plain = $this->signIn($user, $client, $secret, ask: false)->assertOk();
        $plain->assertJsonMissingPath('profile_refresh');

        $identity = $this->signIn($user, $client, $secret)->assertOk();
        $credential = (string) $identity->json('profile_refresh.token');
        $this->assertNotSame('', $credential);
        $this->assertSame(now()->addDays(30)->getTimestamp(), $identity->json('profile_refresh.expires_at'));
        $tokens = DB::table('oauth_access_tokens')->count();

        // A central edit made after the sign-in.
        $user->forceFill(['name' => 'Renamed Person', 'email' => 'renamed@example.test'])->save();

        $logged = [];
        Event::listen(MessageLogged::class, static function (MessageLogged $event) use (&$logged): void {
            $logged[] = $event->message.' '.json_encode($event->context);
        });
        $response = $this->profile($client, $secret, $user->providerSubject(), $credential)
            ->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertExactJson([
                'contract_version' => 1, 'available' => true, 'subject' => $user->providerSubject(),
                'credential_version' => 0, 'recovery_epoch' => 1,
                'name' => 'Renamed Person', 'email' => 'renamed@example.test', 'email_verified' => true,
            ]);
        $this->assertStringNotContainsString($credential, (string) $response->getContent());
        // Reading issues nothing: no new token, no new credential, no later expiry.
        $this->assertSame($tokens, DB::table('oauth_access_tokens')->count());
        $this->profile($client, $secret, $user->providerSubject(), $credential)->assertOk()->assertJsonPath('available', true);
        foreach ($logged as $line) {
            $this->assertStringNotContainsString('example.test', $line);
            $this->assertStringNotContainsString('Person', $line);
        }

        $user->forceFill(['email_verified_at' => null])->save();
        $this->profile($client, $secret, $user->providerSubject(), $credential)->assertOk()->assertJsonMissingPath('email_verified');
    }

    public function test_the_scheduled_token_purge_keeps_a_sign_in_for_as_long_as_its_credential_lasts(): void
    {
        $this->freezeTime();
        [$client, $secret] = $this->client();
        $user = $this->person('Example Person', 'person@example.test');
        $credential = (string) $this->signIn($user, $client, $secret)->json('profile_refresh.token');
        $signIns = DB::table('oauth_access_tokens')->count();

        $this->travel(30 * 86400 - 1)->seconds();
        $this->runScheduled('auth-manager:purge-tokens');
        $this->profile($client, $secret, $user->providerSubject(), $credential)->assertOk()->assertJsonPath('available', true);

        $this->travel(2)->days();
        $this->runScheduled('auth-manager:purge-tokens');
        $this->assertLessThan($signIns, DB::table('oauth_access_tokens')->count());
    }

    public function test_neither_a_client_credential_nor_a_subject_nor_another_persons_credential_discloses_a_profile(): void
    {
        [$client, $secret] = $this->client();
        [$other, $otherSecret] = $this->client();
        $user = $this->person('Example Person', 'person@example.test');
        $neighbour = $this->person('Neighbour Person', 'neighbour@example.test');
        app(OAuthClientGrantService::class)->grant((string) $neighbour->getKey(), (string) $client->getKey());
        app(OAuthClientGrantService::class)->grant((string) $user->getKey(), (string) $other->getKey());
        $credential = (string) $this->signIn($user, $client, $secret)->json('profile_refresh.token');
        $refused = ['contract_version' => 1, 'available' => false, 'recovery_epoch' => 1];

        // The client credential with only a subject is a request error, never a profile.
        $this->withBasicAuth((string) $client->getKey(), $secret)
            ->postJson(self::ENDPOINT, ['subject' => $user->providerSubject()])
            ->assertUnprocessable()->assertJsonMissingPath('name')->assertHeader('Cache-Control', 'no-store, private');
        // A valid credential without the client's secret is not enough either.
        $this->withBasicAuth((string) $client->getKey(), 'wrong-secret')
            ->postJson(self::ENDPOINT, ['subject' => $user->providerSubject(), 'profile_refresh_token' => $credential])
            ->assertUnauthorized()->assertJsonMissingPath('name');
        // This person's credential never reads a neighbour the same client is granted.
        $this->profile($client, $secret, $neighbour->providerSubject(), $credential)->assertOk()->assertExactJson($refused);
        // Another granted client cannot use a credential issued to this one.
        $this->profile($other, $otherSecret, $user->providerSubject(), $credential)->assertOk()->assertExactJson($refused);

        [$version, $tokenId, $mac] = explode('.', $credential);
        $forged = [
            $version.'.'.$tokenId.'.'.strrev($mac),
            $version.'.'.$tokenId.'.',
            'v2.'.$tokenId.'.'.$mac,
            $tokenId,
            $credential.'.extra',
            'v1.'.$tokenId.'x.'.$mac,
            str_repeat('a', 300),
        ];
        foreach ($forged as $attempt) {
            $response = $this->profile($client, $secret, $user->providerSubject(), $attempt);
            strlen($attempt) > 256 ? $response->assertUnprocessable() : $response->assertOk()->assertExactJson($refused);
        }
        foreach (['0'.$user->providerSubject(), ' '.$user->providerSubject(), 'unknown-subject'] as $subject) {
            $this->profile($client, $secret, $subject, $credential)->assertOk()->assertExactJson($refused);
        }
        $this->profile($client, $secret, $user->providerSubject(), $credential)->assertOk()->assertJsonPath('available', true);
    }

    public function test_a_reset_revocation_disable_ungrant_or_expiry_ends_the_credential(): void
    {
        [$client, $secret] = $this->client();
        $user = $this->person('Example Person', 'person@example.test');
        $refused = ['contract_version' => 1, 'available' => false, 'recovery_epoch' => 1];
        $read = fn (string $credential): TestResponse => $this->profile($client, $secret, $user->providerSubject(), $credential)->assertOk();

        // A credential reset, even one that somehow left the token unrevoked: the login
        // generation is immutable, so the old sign-in's credential is never carried forward.
        $credential = (string) $this->signIn($user, $client, $secret)->json('profile_refresh.token');
        $read($credential)->assertJsonPath('available', true);
        User::query()->whereKey($user->getKey())->update(['credential_version' => 1]);
        $read($credential)->assertExactJson($refused);

        // A fresh sign-in under the new generation works, and reports that generation.
        $credential = (string) $this->signIn($user->fresh(), $client, $secret)->json('profile_refresh.token');
        $read($credential)->assertJsonPath('available', true)->assertJsonPath('credential_version', 1);
        DB::table('oauth_access_tokens')->update(['revoked' => true]);
        $read($credential)->assertExactJson($refused);

        $credential = (string) $this->signIn($user->fresh(), $client, $secret)->json('profile_refresh.token');
        $user->forceFill(['disabled_at' => now()])->save();
        $read($credential)->assertExactJson($refused);
        $user->forceFill(['disabled_at' => null])->save();
        $read($credential)->assertJsonPath('available', true);

        app(OAuthClientGrantService::class)->revoke((string) $user->getKey(), (string) $client->getKey());
        $read($credential)->assertExactJson($refused);

        $credential = (string) $this->signIn($user->fresh(), $client, $secret)->json('profile_refresh.token');
        $this->travel(30)->days();
        $this->travel(-1)->minutes();
        $read($credential)->assertJsonPath('available', true);
        $this->travel(2)->minutes();
        $read($credential)->assertExactJson($refused);
        $this->travelBack();

        $credential = (string) $this->signIn($user->fresh(), $client, $secret)->json('profile_refresh.token');
        $user->forceFill(['deleted_at' => now()])->save();
        $read($credential)->assertExactJson($refused);
    }

    public function test_turned_off_the_provider_issues_and_accepts_no_credential(): void
    {
        [$client, $secret] = $this->client();
        $user = $this->person('Example Person', 'person@example.test');
        $credential = (string) $this->signIn($user, $client, $secret)->json('profile_refresh.token');

        config(['auth-manager.reconciliation.profile_refresh_days' => 0]);
        $this->signIn($user, $client, $secret)->assertOk()->assertJsonMissingPath('profile_refresh');
        $this->profile($client, $secret, $user->providerSubject(), $credential)->assertOk()
            ->assertExactJson(['contract_version' => 1, 'available' => false, 'recovery_epoch' => 1]);
    }

    public function test_a_dynamically_registered_client_gets_no_credential_and_no_profile(): void
    {
        [$client, $secret] = $this->client();
        $user = $this->person('Example Person', 'person@example.test');
        $credential = (string) $this->signIn($user, $client, $secret)->json('profile_refresh.token');
        $client->forceFill(['dynamically_registered_at' => now()])->save();

        $this->signIn($user, $client, $secret)->assertOk()->assertJsonMissingPath('profile_refresh');
        $this->profile($client, $secret, $user->providerSubject(), $credential)->assertUnauthorized()->assertJsonMissingPath('name');
    }

    public function test_profile_reads_spend_their_own_budget(): void
    {
        [$client, $secret] = $this->client();
        $user = $this->person('Example Person', 'person@example.test');
        $credential = (string) $this->signIn($user, $client, $secret)->json('profile_refresh.token');
        config(['auth-manager.reconciliation.profile_per_client_per_minute' => 1]);

        $this->profile($client, $secret, $user->providerSubject(), $credential)->assertOk();
        $this->profile($client, $secret, $user->providerSubject(), $credential)->assertTooManyRequests()
            ->assertHeader('Cache-Control', 'no-store, private')->assertJsonMissingPath('name');
        // Status checks for the same client are untouched.
        $this->withBasicAuth((string) $client->getKey(), $secret)
            ->postJson('/api/reconciliation/identity-status', ['subject' => $user->providerSubject()])
            ->assertOk()->assertJsonPath('active', true);
    }

    public function test_a_provider_restored_from_a_backup_answers_no_profile_until_recovered(): void
    {
        [$client, $secret] = $this->client();
        $user = $this->person('Example Person', 'person@example.test');
        $credential = (string) $this->signIn($user, $client, $secret)->json('profile_refresh.token');
        $record = $this->keyDirectory.'/recovery-high-water.json';
        file_put_contents($record, 'not json');
        config(['auth-manager.recovery' => ['epoch' => 1, 'high_water_guard' => true, 'high_water_path' => $record]]);

        $this->profile($client, $secret, $user->providerSubject(), $credential)->assertStatus(503)
            ->assertHeader('Retry-After', '60')->assertHeader('Cache-Control', 'no-store, private')->assertJsonMissingPath('name');
    }

    /** @return array{PassportClient, string} */
    private function client(): array
    {
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Example Application '.Str::random(6), [self::CALLBACK]);

        return [PassportClient::query()->findOrFail($client->getKey()), (string) $client->plainSecret];
    }

    private function person(string $name, string $email, bool $verified = false): User
    {
        return User::factory()->create([
            'name' => $name, 'email' => $email, 'user_role' => 'user', 'credential_version' => 0,
            'email_verified_at' => $verified ? now() : null,
        ]);
    }

    private function profile(PassportClient $client, string $secret, string $subject, string $credential): TestResponse
    {
        Auth::forgetGuards();
        $this->withoutToken();

        return $this->withBasicAuth((string) $client->getKey(), $secret)
            ->postJson(self::ENDPOINT, ['subject' => $subject, 'profile_refresh_token' => $credential]);
    }

    /** The identity response for a fresh authorization-code sign-in by `$user` at `$client`. */
    private function signIn(User $user, PassportClient $client, string $secret, bool $ask = true): TestResponse
    {
        Auth::forgetGuards();
        $this->flushSession();
        $this->withoutToken();
        $this->flushHeaders();
        Auth::shouldUse('web');
        app(OAuthClientGrantService::class)->grant((string) $user->getKey(), (string) $client->getKey());

        $verifier = str_repeat('v', 64);
        $location = (string) $this->actingAs($user)
            ->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $user->credential_version])
            ->get('/oauth/authorize?'.http_build_query([
                'client_id' => (string) $client->getKey(),
                'redirect_uri' => self::CALLBACK,
                'response_type' => 'code',
                'scope' => 'identity:read',
                'state' => 'state-value',
                'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
                'code_challenge_method' => 'S256',
            ]))->headers->get('Location');
        $this->assertStringStartsWith(self::CALLBACK, $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);

        $tokens = $this->postJson('/oauth/token', [
            'grant_type' => 'authorization_code', 'client_id' => (string) $client->getKey(), 'client_secret' => $secret,
            'redirect_uri' => self::CALLBACK, 'code' => $query['code'], 'code_verifier' => $verifier,
        ])->assertOk();

        Auth::forgetGuards();

        return $this->withToken((string) $tokens->json('access_token'))->getJson('/api/oauth/user'.($ask ? '?profile_refresh=1' : ''));
    }
}
