<?php

namespace Tests\Feature;

use BWH\Auth\Models\TwoFactorAttempt;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Mail\EmailProofMail;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\EmailProof;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Sleep;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Passport;
use Tests\TestCase;

/** AR-1: the identity response's `email_verified` claim is true only for a proven, current address. */
final class EmailProofTest extends TestCase
{
    use RefreshDatabase;

    private const CALLBACK = 'https://app.example.test/oauth/callback';

    private const PASSWORD = 'synthetic-password';

    private const NEW_PASSWORD = 'a-new-synthetic-password';

    private string $keyDirectory;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Cache::flush();
        Mail::fake();
        Sleep::fake();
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

    public function test_a_proven_address_is_reported_as_verified(): void
    {
        $user = $this->person(verified: true);

        $this->identityFor($user)->assertOk()->assertJsonPath('email_verified', true);
    }

    public function test_an_unproven_address_omits_the_claim_rather_than_sending_false(): void
    {
        $user = $this->person(verified: false);

        $this->identityFor($user)->assertOk()->assertJsonMissingPath('email_verified');
    }

    public function test_a_verified_emailed_code_proves_only_its_recorded_destination(): void
    {
        $user = $this->person(verified: false);
        $token = $this->postJson('/login/email-code', ['email' => $user->email])->json('attempt_token');

        $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $token, 'code' => TwoFactorAttempt::where('token', TwoFactorAttempt::tokenIndex($token))->sole()->code])->assertOk();

        $this->assertAuthenticatedAs($user);
        $this->assertNotNull($user->fresh()->email_verified_at);
        $this->identityFor($user->fresh())->assertJsonPath('email_verified', true);
    }

    public function test_an_old_attempt_without_destination_evidence_does_not_prove_an_address(): void
    {
        $user = $this->person(verified: false);
        $token = $this->postJson('/login/email-code', ['email' => $user->email])->json('attempt_token');
        $attempt = TwoFactorAttempt::query()->where('token', TwoFactorAttempt::tokenIndex($token))->sole();
        $attempt->forceFill(['recipient_hash' => null])->save();
        $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $token, 'code' => $attempt->code])->assertOk();
        $this->assertNull($user->fresh()->email_verified_at);
        $this->identityFor($user->fresh())->assertJsonMissingPath('email_verified');
    }

    public function test_a_challenge_issued_during_an_address_change_never_proves_the_replacement(): void
    {
        $user = $this->person(verified: false);
        TwoFactorAttempt::creating(static function () use ($user): void {
            User::query()->whereKey($user->id)->update(['email' => 'replacement@example.test']);
        });
        $token = $this->postJson('/login/email-code', ['email' => $user->email])->json('attempt_token');
        $attempt = TwoFactorAttempt::query()->where('token', TwoFactorAttempt::tokenIndex($token))->sole();
        $this->assertTrue($attempt->wasMailedTo('person@example.test'));
        $this->assertFalse($attempt->wasMailedTo('replacement@example.test'));
        $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $token, 'code' => $attempt->code])->assertOk();
        $this->assertNull($user->fresh()->email_verified_at);
        $this->identityFor($user->fresh())->assertJsonMissingPath('email_verified');
    }

    public function test_a_password_alone_proves_nothing(): void
    {
        config(['auth-manager.sign_in.code_after_password' => false]);
        $user = $this->person(verified: false);

        $this->post('/login', ['email' => $user->email, 'password' => self::PASSWORD]);

        $this->assertAuthenticatedAs($user);
        $this->assertNull($user->fresh()->email_verified_at);
    }

    public function test_an_address_change_withdraws_codes_mailed_to_the_former_address(): void
    {
        $user = $this->person(verified: false);
        $token = $this->postJson('/login/email-code', ['email' => $user->email])->json('attempt_token');
        $code = (string) TwoFactorAttempt::where('token', TwoFactorAttempt::tokenIndex($token))->sole()->code;

        Auth::forgetGuards();
        $this->recentlySignedIn($this->administrator())
            ->patchJson("/api/admin/users/{$user->id}/email", ['email' => 'changed@example.test'])
            ->assertOk();
        Auth::forgetGuards();
        $this->app['auth']->guard('web')->logout();

        $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $token, 'code' => $code]);

        $this->assertSame(0, TwoFactorAttempt::query()->where('user_id', $user->id)->count(), 'The change withdraws codes still outstanding.');
        $this->assertSame('changed@example.test', $user->fresh()->email);
        $this->assertNull($user->fresh()->email_verified_at);
    }

    public function test_an_address_change_clears_proof_and_the_claim(): void
    {
        $user = $this->person(verified: true);

        $this->recentlySignedIn($this->administrator())
            ->patchJson("/api/admin/users/{$user->id}/email", ['email' => 'changed@example.test'])
            ->assertOk();

        $this->assertNull($user->fresh()->email_verified_at);
        $this->identityFor($user->fresh())->assertJsonMissingPath('email_verified');
    }

    public function test_proof_for_an_address_the_account_no_longer_has_is_not_recorded(): void
    {
        $user = $this->person(verified: false);
        $stale = User::query()->findOrFail($user->id);
        DB::table('users')->where('id', $user->id)->update(['email' => 'changed@example.test']);

        app(EmailProof::class)->proveCurrentAddress($stale);

        $this->assertNull($user->fresh()->email_verified_at);
    }

    public function test_proof_already_recorded_keeps_its_original_time(): void
    {
        $user = $this->person(verified: false);
        $user->forceFill(['email_verified_at' => now()->subYear()])->save();
        $original = $user->fresh()->email_verified_at;

        app(EmailProof::class)->proveCurrentAddress($user->fresh());

        $this->assertEquals($original, $user->fresh()->email_verified_at);
    }

    public function test_completing_an_emailed_password_reset_proves_the_address(): void
    {
        config(['auth-manager.sign_in.password_reset' => true]);
        $user = $this->person(verified: false);
        $token = Password::broker()->createToken($user);

        $this->post('/reset-password', $this->resetFields($user, $token))->assertRedirect();

        $this->assertNotNull($user->fresh()->email_verified_at);
    }

    public function test_a_reset_link_mailed_before_an_address_change_stops_working(): void
    {
        config(['auth-manager.sign_in.password_reset' => true]);
        $user = $this->person(verified: false);
        $token = Password::broker()->createToken($user);
        $formerEmail = $user->email;

        $this->recentlySignedIn($this->administrator())
            ->patchJson("/api/admin/users/{$user->id}/email", ['email' => 'changed@example.test'])
            ->assertOk();
        $this->app['auth']->guard('web')->logout();

        $this->assertSame(0, DB::table('password_reset_tokens')->where('email', $formerEmail)->count());
        $this->post('/reset-password', ['token' => $token, 'email' => 'changed@example.test', 'password' => self::NEW_PASSWORD, 'password_confirmation' => self::NEW_PASSWORD]);

        $this->assertNull($user->fresh()->email_verified_at);
    }

    public function test_an_account_an_administrator_creates_is_proven_by_the_link_mailed_to_it(): void
    {
        $admin = $this->administrator();
        $id = $this->recentlySignedIn($admin)->postJson('/api/admin/users', $this->newPerson())
            ->assertCreated()->assertJsonPath('email_proof_sent', true)->json('user.id');
        $person = User::query()->findOrFail($id);
        // Created unproven, so a relying application that needs proof refuses the person.
        $this->identityFor($person)->assertOk()->assertJsonMissingPath('email_verified');
        $link = $this->mailedProofLink('new-person@example.test');

        // Opening the link, as a mail scanner would, proves nothing yet.
        $this->signedOut()->get($link)->assertOk()->assertSee('Confirm my email address');
        $this->assertNull($person->fresh()->email_verified_at);

        $this->post($link)->assertRedirect($link);
        $this->get($link)->assertOk()->assertSee('Your email address is confirmed');

        $this->assertNotNull($person->fresh()->email_verified_at);
        $this->recentlySignedIn($admin)->getJson("/api/admin/users/{$id}")->assertJsonPath('user.email_verified', true);
        $this->identityFor($person->fresh())->assertOk()->assertJsonPath('email_verified', true);
    }

    public function test_a_confirmation_link_is_on_the_configured_application_url_and_still_proves_the_address(): void
    {
        config(['app.url' => 'https://id.example.test']);
        $admin = $this->administrator();
        $id = $this->recentlySignedIn($admin)->postJson('https://other.example.test/api/admin/users', $this->newPerson())->assertCreated()->json('user.id');

        $link = $this->mailedProofLink('new-person@example.test');
        $this->assertStringStartsWith('https://id.example.test/', $link);
        $this->assertStringNotContainsString('other.example.test', $link);

        // The signature covers the path alone, so the link holds on the address it now names.
        $this->signedOut()->post($link)->assertRedirect();
        $this->assertNotNull(User::query()->findOrFail($id)->email_verified_at);
    }

    public function test_a_confirmation_link_mailed_before_an_address_change_does_not_prove_the_new_address(): void
    {
        $admin = $this->administrator();
        $id = $this->recentlySignedIn($admin)->postJson('/api/admin/users', $this->newPerson())->assertCreated()->json('user.id');
        $formerLink = $this->mailedProofLink('new-person@example.test');
        $this->recentlySignedIn($admin)->patchJson("/api/admin/users/{$id}/email", ['email' => 'corrected@example.test'])->assertOk();

        $this->signedOut()->get($formerLink)->assertForbidden()->assertDontSee('Confirm my email address');
        $this->post($formerLink)->assertForbidden();

        $person = User::query()->findOrFail($id);
        $this->assertNull($person->email_verified_at);

        // Only a link mailed to the corrected address proves it.
        Mail::fake();
        $this->travel(61)->seconds();
        $this->recentlySignedIn($admin)->postJson("/api/admin/users/{$id}/email-proof")->assertOk();
        $link = $this->mailedProofLink('corrected@example.test');
        $this->identityFor($person)->assertJsonMissingPath('email_verified');

        $this->signedOut()->post($link)->assertRedirect();

        $this->assertSame('corrected@example.test', $person->fresh()->email);
        $this->assertNotNull($person->fresh()->email_verified_at);
    }

    public function test_an_altered_borrowed_or_expired_confirmation_link_proves_nothing(): void
    {
        $person = $this->person(verified: false);
        $other = $this->person(verified: false, email: 'other@example.test');
        $link = app(EmailProof::class)->link($person);
        $this->assertStringNotContainsString('person@example.test', $link);
        $this->assertStringNotContainsString(rawurlencode('person@example.test'), $link);

        $altered = preg_replace('/address=[0-9a-f]+/', 'address='.str_repeat('0', 64), $link);
        $borrowed = str_replace("/email/confirm/{$person->id}", "/email/confirm/{$other->id}", $link);
        $unsigned = (string) preg_replace('/&?signature=[0-9a-f]+/', '', $link);
        foreach ([$altered, $borrowed, $unsigned] as $attempt) {
            $this->assertNotSame($link, $attempt);
            $this->post($attempt)->assertForbidden();
        }

        $this->travel(EmailProof::LINK_DAYS + 1)->days();
        $this->post($link)->assertForbidden();

        $this->assertNull($person->fresh()->email_verified_at);
        $this->assertNull($other->fresh()->email_verified_at);
    }

    public function test_a_confirmation_link_cannot_prove_an_address_that_changes_while_it_is_followed(): void
    {
        $person = $this->person(verified: false);
        $link = app(EmailProof::class)->link($person);
        // The address changes between the link's check and the write that records proof.
        User::retrieved(static function (User $user) use ($person): void {
            if ($user->is($person)) {
                DB::table('users')->where('id', $person->id)->update(['email' => 'replacement@example.test']);
            }
        });

        $this->post($link);

        $this->assertSame('replacement@example.test', DB::table('users')->where('id', $person->id)->value('email'));
        $this->assertNull(DB::table('users')->where('id', $person->id)->value('email_verified_at'));
    }

    private function person(bool $verified, string $email = 'person@example.test'): User
    {
        return User::factory()->create([
            'email' => $email,
            'password' => self::PASSWORD,
            'user_role' => 'user',
            'email_verified_at' => $verified ? now() : null,
        ]);
    }

    private function administrator(): User
    {
        return User::factory()->create(['email' => 'admin@example.test', 'user_role' => 'admin']);
    }

    /** The identity response for a fresh authorization-code login by `$user`. */
    private function identityFor(User $user): TestResponse
    {
        // A fresh browser: nothing carried over from an earlier request in the test (an admin's
        // session, its recorded sign-in context) may decide this person's authorization.
        // Nor the bearer token and API guard an earlier identity read left as the defaults.
        Auth::forgetGuards();
        $this->flushSession();
        $this->withoutToken();
        Auth::shouldUse('web');

        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Example Application '.Str::random(6), [self::CALLBACK]);
        app(OAuthClientGrantService::class)->grant((string) $user->getKey(), (string) $client->getKey());

        $location = (string) $this->actingAs($user)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $user->credential_version])->get('/oauth/authorize?'.http_build_query([
            'client_id' => (string) $client->getKey(),
            'redirect_uri' => self::CALLBACK,
            'response_type' => 'code',
            'scope' => 'identity:read',
            'state' => 'state-value',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $this->verifier(), true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
        ]))->headers->get('Location');
        $this->assertStringStartsWith(self::CALLBACK, $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);

        $tokens = $this->postJson('/oauth/token', [
            'grant_type' => 'authorization_code', 'client_id' => (string) $client->getKey(), 'client_secret' => (string) $client->plain_secret,
            'redirect_uri' => self::CALLBACK, 'code' => $query['code'], 'code_verifier' => $this->verifier(),
        ])->assertOk();

        Auth::forgetGuards();

        return $this->withToken((string) $tokens->json('access_token'))->getJson('/api/oauth/user');
    }

    private function verifier(): string
    {
        return str_repeat('v', 64);
    }

    /** @return array<string, string> */
    private function resetFields(User $user, string $token): array
    {
        return ['token' => $token, 'email' => $user->email, 'password' => self::NEW_PASSWORD, 'password_confirmation' => self::NEW_PASSWORD];
    }

    /** @return array<string, mixed> */
    private function newPerson(): array
    {
        return ['name' => 'New Person', 'email' => 'new-person@example.test', 'password' => self::PASSWORD,
            'password_confirmation' => self::PASSWORD, 'enabled' => true, 'client_ids' => []];
    }

    /** The confirmation link in the one mail sent to `$email`. */
    private function mailedProofLink(string $email): string
    {
        $links = [];
        Mail::assertSent(EmailProofMail::class, static function (EmailProofMail $mail) use ($email, &$links): bool {
            if ($mail->hasTo($email)) {
                $links[] = $mail->link;
            }

            return true;
        });
        $this->assertCount(1, $links);

        return $links[0];
    }

    /** A fresh browser that nobody is signed in to: the link works for its recipient regardless. */
    private function signedOut(): static
    {
        Auth::forgetGuards();
        $this->flushSession();

        return $this;
    }
}
