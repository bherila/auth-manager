<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\AuthManager\Http\Middleware\EnforceAuthenticationRequest;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use BWH\AuthManager\Services\MinimumSignIn;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Database\Events\TransactionBeginning;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use InvalidArgumentException;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Passport;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/** An application's minimum sign-in, for people signing in to it (docs/minimum-sign-in.md). */
final class MinimumSignInTest extends TestCase
{
    use RefreshDatabase;
    use RequiresFederatedSignIn;

    private const CALLBACK = 'https://app.example.test/oauth/callback';

    private const SINGLE = AuthenticationRequirement::ACR_SINGLE;

    private const MFA = AuthenticationRequirement::ACR_MFA;

    private const PASSKEY = AuthenticationRequirement::ACR_PHISHING_RESISTANT;

    private string $keyDirectory;

    private User $person;

    private Client $client;

    private RegisteredApplication $application;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Cache::flush();
        $this->keyDirectory = storage_path('framework/testing/oauth-'.Str::uuid());
        File::ensureDirectoryExists($this->keyDirectory, 0700);
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key, $privateKey);
        File::put($this->keyDirectory.'/oauth-private.key', $privateKey);
        File::put($this->keyDirectory.'/oauth-public.key', openssl_pkey_get_details($key)['key']);
        chmod($this->keyDirectory.'/oauth-private.key', 0600);
        chmod($this->keyDirectory.'/oauth-public.key', 0600);
        Passport::loadKeysFrom($this->keyDirectory);

        $this->person = $this->account('person@example.test');
        $this->client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Example Application', [self::CALLBACK]);
        $this->application = RegisteredApplication::query()->create(['key' => 'example', 'name' => 'Example', 'launch_url' => 'https://app.example.test', 'enabled' => true]);
        $this->application->clients()->attach($this->client->getKey());
        app(OAuthClientGrantService::class)->grant((string) $this->person->getKey(), (string) $this->client->getKey());
    }

    protected function tearDown(): void
    {
        File::deleteDirectory($this->keyDirectory);
        Carbon::setTestNow();
        parent::tearDown();
    }

    /** @return array<string, array{string|null, string, bool}> */
    public static function ladder(): array
    {
        return [
            'no minimum accepts a password' => [null, self::SINGLE, true],
            'two steps refuses a password' => ['mfa', self::SINGLE, false],
            'two steps accepts two steps' => ['mfa', self::MFA, true],
            'two steps accepts a passkey' => ['mfa', self::PASSKEY, true],
            'passkey only refuses two steps' => ['phishing-resistant', self::MFA, false],
            'passkey only accepts a passkey' => ['phishing-resistant', self::PASSKEY, true],
        ];
    }

    #[DataProvider('ladder')]
    public function test_a_sign_in_continues_only_when_it_reaches_the_level(?string $level, string $acr, bool $accepted): void
    {
        $this->minimum($level);
        $this->passkey();

        $response = $this->signedIn($acr)->get($this->url());

        if ($accepted) {
            $this->assertArrayHasKey('code', $this->answer($response));
        } else {
            $response->assertRedirect('/login');
            $this->assertDatabaseCount('oauth_auth_codes', 0);
        }
    }

    public function test_the_sign_in_page_says_which_application_asks_and_offers_only_what_reaches_the_level(): void
    {
        $this->minimum('phishing-resistant');

        $this->get($this->url())->assertRedirect('/login');
        $this->get('/login')->assertOk()->assertSee('Example')->assertSee('needs a sign-in with a passkey.')
            ->assertSee('id="passkey-login-mount"', false)->assertDontSee('id="password"', false)
            ->assertDontSee('or your email and password')->assertSee('No passkey yet?');

        // Someone without one signs in as usual, and lands where a passkey is added.
        $this->get('/login?add_passkey=1')->assertOk()->assertSee('id="password"', false);
        $this->post('/login', ['email' => $this->person->email, 'password' => 'synthetic-password'])->assertRedirect(route('auth-manager.settings.passkeys'));
    }

    public function test_a_stronger_sign_in_continues_and_a_weaker_one_is_explained_rather_than_looping(): void
    {
        $this->minimum('phishing-resistant');
        $this->passkey();
        $this->signedIn(self::SINGLE)->get($this->url())->assertRedirect('/login');
        $this->signedIn(self::PASSKEY)->get($this->url());
        $this->assertDatabaseCount('oauth_auth_codes', 1);
        $this->assertFalse(session()->has(EnforceAuthenticationRequest::SESSION_KEY));

        $this->signedIn(self::SINGLE)->get($this->url())->assertRedirect('/login');
        $page = $this->signedIn(self::SINGLE)->get($this->url())->assertForbidden()
            ->assertSee('needs a stronger sign-in')->assertSee('Sign in again')->assertDontSee('Add a passkey');
        parse_str((string) parse_url($page->viewData('back'), PHP_URL_QUERY), $back);
        $this->assertSame(['unmet_authentication_requirements', 'state-value'], [$back['error'], $back['state']]);
    }

    public function test_an_account_that_cannot_reach_the_level_is_told_why(): void
    {
        $this->minimum('phishing-resistant');
        $this->signedIn(self::SINGLE)->get($this->url())->assertForbidden()->assertSee('Your account has no passkey yet.')
            ->assertSee(route('auth-manager.settings.passkeys'));

        $this->signedIn(self::SINGLE)->get($this->url(), ['Accept-Language' => 'es'])->assertForbidden()
            ->assertSeeText('Tu cuenta aún no tiene una llave de acceso. Añade una, vuelve a abrir')->assertSee('requiere un inicio de sesión más seguro');

        // Also when the client asks for the same, which alone would send them back to it with an error.
        $this->signedIn(self::SINGLE)->get($this->url(['acr_values' => self::PASSKEY]))->assertForbidden()->assertSee('Your account has no passkey yet.');

        $this->minimum('mfa');
        config(['auth-manager.sign_in.code_after_password' => true]);
        $this->signedIn(self::SINGLE)->get($this->url())->assertRedirect('/login');
        $this->person->forceFill(['password_removed_at' => now()])->save();
        $this->flushSession();
        $this->signedIn(self::SINGLE)->get($this->url())->assertForbidden()->assertSee('Your account has no passkey yet.');

        $test = (new User)->forceFill(['is_test_login' => true]);
        $this->assertSame(MinimumSignIn::OBSTACLE_TEST_LOGIN, app(MinimumSignIn::class)->obstacle($test, 'mfa'));
    }

    public function test_an_account_that_must_use_its_organization_is_told_that_it_does_not_count(): void
    {
        $this->minimum('mfa');
        $this->passkey();
        [, $rule] = $this->requireFederation($this->person);

        $this->assertSame(MinimumSignIn::OBSTACLE_ORGANIZATION, app(MinimumSignIn::class)->obstacle($this->person, 'mfa'));
        $rule->forceFill(['fallback_mode' => 'always', 'fallback_methods' => ['passkey']])->save();
        $this->assertNull(app(MinimumSignIn::class)->obstacle($this->person, 'mfa'));
        $this->signedIn(self::SINGLE)->get($this->url())->assertRedirect('/login');
    }

    public function test_the_client_s_own_request_must_hold_as_well(): void
    {
        $this->minimum('mfa');
        $this->passkey();

        $this->signedIn(self::MFA)->get($this->url(['acr_values' => self::PASSKEY]))->assertRedirect('/login');
        $this->signedIn(self::SINGLE, ['pwd'])->get($this->url(['acr_values' => 'urn:auth-manager:amr:pwd']))
            ->assertRedirect(self::CALLBACK.'?'.http_build_query(['error' => 'unmet_authentication_requirements',
                'error_description' => 'The application accepts none of the requested sign-in methods.', 'state' => 'state-value']));
    }

    public function test_someone_without_access_is_told_that_and_not_asked_for_a_passkey(): void
    {
        $this->minimum('phishing-resistant');
        app(OAuthClientGrantService::class)->revoke((string) $this->person->getKey(), (string) $this->client->getKey());

        $this->signedIn(self::SINGLE)->get($this->url())->assertRedirect(route('auth-manager.applications', ['access_denied' => 1]));
    }

    public function test_a_level_raised_while_someone_signs_in_still_applies(): void
    {
        $code = $this->answer($this->signedIn(self::SINGLE)->get($this->url()))['code'];
        $this->minimum('mfa');
        $this->token(['grant_type' => 'authorization_code', 'redirect_uri' => self::CALLBACK, 'code' => $code, 'code_verifier' => $this->verifier()])->assertStatus(400);
        $this->assertDatabaseCount('oauth_access_tokens', 0);

        // A consent screen may be open while the level changes.
        $this->minimum(null);
        $consent = $this->signedIn(self::SINGLE)->get($this->url(['prompt' => 'consent']))->assertOk();
        $this->minimum('mfa');
        $this->post('/oauth/authorize', ['auth_token' => $consent->viewData('authToken')]);
        $this->assertDatabaseCount('oauth_auth_codes', 1);
    }

    public function test_a_level_raised_while_a_code_is_exchanged_starts_no_connection(): void
    {
        $code = $this->answer($this->signedIn(self::SINGLE)->get($this->url()))['code'];
        // The code has been checked by the time the token is saved.
        Event::listen(TransactionBeginning::class, fn () => $this->minimum('mfa'));

        $this->token(['grant_type' => 'authorization_code', 'redirect_uri' => self::CALLBACK, 'code' => $code, 'code_verifier' => $this->verifier()])->assertUnauthorized();

        $this->assertDatabaseCount('oauth_access_tokens', 0);
        $this->assertDatabaseCount('oauth_refresh_tokens', 0);
    }

    public function test_a_stop_chosen_while_a_connection_refreshes_ends_it(): void
    {
        $weak = $this->connect(self::SINGLE);
        // The refresh token has been checked by the time the new token is saved.
        Event::listen(TransactionBeginning::class, fn () => DB::table('registered_applications')
            ->update(['minimum_sign_in' => 'mfa', 'minimum_sign_in_on_refresh' => 'mfa']));

        $this->refresh($weak)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

        $this->assertDatabaseCount('oauth_access_tokens', 1);
        $this->assertSame(0, DB::table('oauth_refresh_tokens')->where('revoked', false)->count());
        $this->assertSame(1, AuthAuditLog::where('event', MinimumSignIn::STOPPED_EVENT)->count());
    }

    public function test_by_default_existing_connections_keep_refreshing_with_the_sign_in_they_came_from(): void
    {
        $weak = $this->connect(self::SINGLE);
        $before = DB::table('oauth_access_tokens')->first(['auth_time', 'amr', 'acr']);
        $this->connect(self::PASSKEY);

        $this->save('mfa')->assertOk()->assertJsonPath('level', 'mfa')->assertJsonPath('level_on_refresh', null)->assertJsonPath('ending', 0);

        $this->travel(1)->hours();
        $this->refresh($weak)->assertOk();
        $this->assertEquals($before, DB::table('oauth_access_tokens')->where('acr', self::SINGLE)->where('revoked', false)->first(['auth_time', 'amr', 'acr']));
        // The next authorization needs the new level.
        $this->passkey();
        $this->signedIn(self::SINGLE)->get($this->url())->assertRedirect('/login');
    }

    public function test_stopping_ends_only_connections_below_the_level_at_their_next_refresh(): void
    {
        $other = $this->account('second@example.test');
        app(OAuthClientGrantService::class)->grant((string) $other->getKey(), (string) $this->client->getKey());
        $weak = $this->connect(self::SINGLE);
        $strong = $this->connect(self::MFA, $other);

        $this->save('mfa', 'stop')->assertOk()->assertJsonPath('level_on_refresh', 'mfa')->assertJsonPath('ending', 1)->assertJsonPath('affected.mfa', 0);

        $this->refresh($weak)->assertStatus(400);
        $this->refresh($strong)->assertOk();
        $this->assertSame(1, AuthAuditLog::query()->where('event', MinimumSignIn::STOPPED_EVENT)->where('user_id', $this->person->id)->count());
        $this->assertSame(1, DB::table('oauth_refresh_tokens')->where('revoked', true)->whereIn('access_token_id', DB::table('oauth_access_tokens')->where('user_id', $this->person->id)->select('id'))->count());
        // It ended for good: a lower level later doesn't bring it back.
        $this->save(null)->assertJsonPath('ending', 0)->assertJsonPath('level_on_refresh', null);
        $this->refresh($weak)->assertStatus(400);
        $this->assertSame(1, AuthAuditLog::query()->where('event', MinimumSignIn::STOPPED_EVENT)->count());
    }

    public function test_the_count_is_one_per_person_and_client_that_could_still_refresh(): void
    {
        $this->connect(self::SINGLE);
        $this->connect(self::SINGLE);
        $two = $this->account('second@example.test');
        $gone = $this->account('third@example.test');
        foreach ([$two, $gone] as $person) {
            app(OAuthClientGrantService::class)->grant((string) $person->getKey(), (string) $this->client->getKey());
        }
        $this->connect(self::MFA, $two);
        $this->connect(self::SINGLE, $gone);
        $gone->increment('credential_version');
        $this->administrator()->getJson($this->endpoint())->assertOk()
            ->assertJsonPath('affected', ['mfa' => 1, 'phishing-resistant' => 2])->assertJsonPath('without_passkey', 3);

        // A sign-in from before contexts were recorded is below every level.
        DB::table('oauth_access_tokens')->where('user_id', $two->id)->update(['acr' => null, 'amr' => null, 'auth_time' => null]);
        $this->getJson($this->endpoint())->assertJsonPath('affected', ['mfa' => 2, 'phishing-resistant' => 2]);
        $this->travelTo(DB::table('oauth_refresh_tokens')->max('expires_at'));
        $this->assertSame(0, app(MinimumSignIn::class)->affected($this->application, 'phishing-resistant'));
    }

    public function test_raising_again_with_keep_leaves_the_earlier_stop_in_force(): void
    {
        $this->connect(self::SINGLE);
        $two = $this->account('second@example.test');
        app(OAuthClientGrantService::class)->grant((string) $two->getKey(), (string) $this->client->getKey());
        $middle = $this->connect(self::MFA, $two);

        $this->save('mfa', 'stop');
        $this->save('phishing-resistant')->assertJsonPath('level_on_refresh', 'mfa')->assertJsonPath('ending', 1)
            ->assertJsonPath('affected.phishing-resistant', 1);
        $middle = $this->refresh($middle)->assertOk()->json('refresh_token');

        // The rest can be stopped later without changing the level.
        $this->save('phishing-resistant', 'stop')->assertJsonPath('ending', 2);
        $this->refresh($middle)->assertStatus(400);
    }

    public function test_the_choice_and_the_count_are_audited_once(): void
    {
        $this->connect(self::SINGLE);
        $this->save('mfa')->assertOk();
        $this->save('mfa')->assertOk();

        $audit = AuthAuditLog::query()->where('event', MinimumSignIn::SET_EVENT)->sole();
        $this->assertEquals([
            'application_key' => 'example', 'level' => 'mfa', 'previous' => ['minimum_sign_in' => null, 'minimum_sign_in_on_refresh' => null],
            'existing_connections' => 'keep', 'affected_connections' => 1,
        ], $audit->metadata);
        $this->assertDatabaseHas('registered_applications', ['key' => 'example', 'minimum_sign_in' => 'mfa', 'minimum_sign_in_on_refresh' => null]);
    }

    public function test_only_provider_administrators_may_read_or_change_it_and_only_to_a_known_level(): void
    {
        $this->actingAs($this->person)->getJson($this->endpoint())->assertForbidden();
        $this->actingAs($this->person)->putJson($this->endpoint(), ['level' => null])->assertForbidden();
        $this->save('hwk')->assertUnprocessable();
        $this->administrator()->putJson($this->endpoint(), [])->assertUnprocessable();
        $this->save('mfa', 'later')->assertUnprocessable();
        $this->assertNull($this->application->fresh()->minimum_sign_in);
    }

    public function test_a_directory_copy_carries_the_level_and_an_older_archive_reads_without_one(): void
    {
        config(['app.url' => 'https://id.example.test', 'bherila-auth.passkeys.rp_id' => 'example.test']);
        $current = app(DirectoryTransfer::class)->snapshot();
        $older = $current;
        unset($older['tables']['registered_applications'][0]['minimum_sign_in'], $older['tables']['registered_applications'][0]['minimum_sign_in_on_refresh']);
        $bytes = json_encode($older, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $read = DirectoryArchive::decode(json_encode(['format' => DirectoryArchive::FORMAT, 'version' => 10, 'sha256' => hash('sha256', $bytes), 'payload' => base64_encode($bytes)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        $this->assertSame($current['tables'], $read['payload']['tables']);

        $this->minimum('mfa');
        $carried = app(DirectoryTransfer::class)->snapshot();
        $this->assertSame(base64_encode('mfa'), $carried['tables']['registered_applications'][0]['minimum_sign_in']);

        foreach (['strongest', ''] as $invalid) {
            $carried['tables']['registered_applications'][0]['minimum_sign_in'] = base64_encode($invalid);
            try {
                $this->import($carried);
                $this->fail("The archive's level '{$invalid}' was accepted.");
            } catch (InvalidArgumentException $exception) {
                $this->assertStringContainsString('invalid minimum sign-in', $exception->getMessage());
            }
        }
    }

    public function test_the_migration_rolls_back_and_returns_accepting_any_sign_in(): void
    {
        $this->minimum('mfa');
        $migration = require database_path('migrations/2026_12_30_000000_add_minimum_sign_in_to_registered_applications.php');
        $migration->down();
        $this->assertFalse(Schema::hasColumn('registered_applications', 'minimum_sign_in'));
        $this->assertFalse(Schema::hasColumn('registered_applications', 'minimum_sign_in_on_refresh'));
        $migration->up();
        $this->assertNull($this->application->fresh()->minimum_sign_in);
    }

    /** @param  array<string, mixed>  $payload */
    private function import(array $payload): void
    {
        app(DirectoryTransfer::class)->import(hash('sha256', 'synthetic'), $payload, false);
    }

    private function account(string $email): User
    {
        return User::factory()->create(['email' => $email, 'password' => 'synthetic-password', 'user_role' => 'user']);
    }

    private function minimum(?string $level): void
    {
        $this->application->forceFill(['minimum_sign_in' => $level])->save();
    }

    private function passkey(): void
    {
        PasskeyCredential::query()->create(['user_id' => $this->person->getKey(), 'credential_id' => Str::random(8), 'public_key' => 'synthetic', 'counter' => 0]);
    }

    /** @param  list<string>  $amr */
    private function signedIn(string $acr, array $amr = ['pwd'], ?User $person = null): static
    {
        $person ??= $this->person;
        Auth::forgetGuards();
        if ((session(AuthenticationContext::SESSION_KEY)['user_id'] ?? null) !== (string) $person->getKey()) {
            $this->flushSession();
        }
        // Each request has its own controller, with its own guard, outside a test.
        foreach (Route::getRoutes()->getRoutes() as $route) {
            $route->flushController();
        }

        return $this->actingAs($person->fresh())->withSession([
            AuthenticationContext::SESSION_KEY => ['user_id' => (string) $person->getKey(), 'auth_time' => now()->getTimestamp(),
                'amr' => $amr, 'acr' => $acr, 'presentation' => Str::random(32)],
            EnsureCredentialVersion::SESSION_KEY => (int) $person->fresh()->credential_version,
        ]);
    }

    /** @param  array<string, string>  $extra */
    private function url(array $extra = []): string
    {
        return '/oauth/authorize?'.http_build_query([
            'client_id' => (string) $this->client->getKey(), 'redirect_uri' => self::CALLBACK, 'response_type' => 'code',
            'scope' => 'identity:read', 'state' => 'state-value', 'code_challenge_method' => 'S256',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $this->verifier(), true)), '+/', '-_'), '='), ...$extra,
        ]);
    }

    private function verifier(): string
    {
        return str_repeat('v', 64);
    }

    /** @return array<string, string> */
    private function answer(TestResponse $response): array
    {
        $location = (string) $response->headers->get('Location');
        $this->assertStringStartsWith(self::CALLBACK, $location, "Status {$response->getStatusCode()}: {$location}");
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);

        return $query;
    }

    /** A connection made with this sign-in. @return string its refresh token */
    private function connect(string $acr, ?User $person = null): string
    {
        $code = $this->answer($this->signedIn($acr, person: $person)->get($this->url()))['code'];

        return $this->token(['grant_type' => 'authorization_code', 'redirect_uri' => self::CALLBACK, 'code' => $code, 'code_verifier' => $this->verifier()])
            ->assertOk()->json('refresh_token');
    }

    private function refresh(string $token): TestResponse
    {
        return $this->token(['grant_type' => 'refresh_token', 'refresh_token' => $token]);
    }

    /** @param  array<string, string>  $input */
    private function token(array $input): TestResponse
    {
        return $this->postJson('/oauth/token', ['client_id' => (string) $this->client->getKey(), 'client_secret' => (string) $this->client->plain_secret, ...$input]);
    }

    private function endpoint(): string
    {
        return '/api/admin/applications/example/minimum-sign-in';
    }

    private function administrator(): static
    {
        $administrator = User::query()->where('email', 'admin@example.test')->first() ?? $this->account('admin@example.test');
        $administrator->forceFill(['user_role' => 'admin'])->save();

        return $this->signedIn(self::SINGLE, person: $administrator);
    }

    private function save(?string $level, ?string $existing = null): TestResponse
    {
        return $this->administrator()->putJson($this->endpoint(), ['level' => $level, ...($existing === null ? [] : ['existing' => $existing])]);
    }
}
