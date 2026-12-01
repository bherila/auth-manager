<?php

namespace Tests\Feature;

use BWH\Auth\Mail\TwoFactorLoginMail;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Support\SignInApplicationContext;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Sleep;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository;
use Tests\TestCase;

/**
 * A sign-in started by an application returns to it, even after the first completed sign-in
 * consumed the single-use intended URL. The reported case: password sign-in, the application
 * refuses it (an unconfirmed address), the person comes back and signs in by emailed code, and
 * used to stop at a dead-end provider home.
 */
final class SignInApplicationReturnTest extends TestCase
{
    use RefreshDatabase;

    private const CALLBACK = 'https://app.example.test/oauth/callback';

    private const LAUNCH = 'https://app.example.test/login';

    private const PASSWORD = 'synthetic-password-1';

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Mail::fake();
        Sleep::fake();
        config(['auth-manager.sign_in.code_after_password' => false, 'auth-manager.sign_in.code_only' => true]);
    }

    public function test_a_second_sign_in_after_the_application_refused_the_first_returns_to_the_application(): void
    {
        [$user, $client] = $this->granted();

        $this->get('/oauth/authorize?'.$this->authorization($client))->assertRedirect('/login');
        $this->get('/login')->assertOk();
        // The first sign-in completes and consumes the intended authorization request.
        $this->post('/login', ['email' => $user->email, 'password' => self::PASSWORD])
            ->assertRedirectContains(url('/oauth/authorize?'));
        $this->assertNull(session('url.intended'));

        // The application refused that sign-in; the person comes back and signs in by emailed code.
        Auth::forgetGuards();
        $redirect = $this->signInByEmailedCode($user);

        $this->assertSame('/sign-in-return?client_id='.$client->getKey(), $redirect);
        $this->get($redirect)->assertRedirect(self::LAUNCH);
        $this->assertNull(session(SignInApplicationContext::SESSION_KEY), 'The return is used once.');
    }

    public function test_the_return_holds_when_the_sign_in_page_is_shown_again_after_the_first_sign_in(): void
    {
        [$user, $client] = $this->granted();
        $this->get('/oauth/authorize?'.$this->authorization($client));
        $this->get('/login');
        $this->post('/login', ['email' => $user->email, 'password' => self::PASSWORD]);

        // Back to the sign-in page itself, with no intended URL left: the context stays.
        Auth::forgetGuards();
        $this->get('/login')->assertOk();

        $this->assertSame('/sign-in-return?client_id='.$client->getKey(), $this->signInByEmailedCode($user));
    }

    public function test_a_direct_provider_sign_in_still_lands_on_the_provider_home(): void
    {
        [$user] = $this->granted();
        $this->get('/login')->assertOk();

        $this->assertSame('/', $this->signInByEmailedCode($user));
    }

    public function test_the_context_lapses(): void
    {
        [$user, $client] = $this->granted();
        $this->get('/oauth/authorize?'.$this->authorization($client));
        $this->get('/login');
        $this->post('/login', ['email' => $user->email, 'password' => self::PASSWORD]);
        Auth::forgetGuards();

        $this->travel(31)->minutes();

        $this->assertSame('/', $this->signInByEmailedCode($user));
    }

    public function test_another_destination_replaces_the_context(): void
    {
        [$user, $client] = $this->granted();
        $this->get('/oauth/authorize?'.$this->authorization($client));
        $this->get('/login');
        $this->post('/login', ['email' => $user->email, 'password' => self::PASSWORD]);
        Auth::forgetGuards();

        // A later sign-in for the provider's own settings is that sign-in's destination.
        session()->put('url.intended', url('/settings'));
        $this->get('/login')->assertOk();
        $this->assertNull(session(SignInApplicationContext::SESSION_KEY));
        $this->assertSame(url('/settings'), $this->signInByEmailedCode($user));
    }

    public function test_the_return_still_rechecks_the_grant(): void
    {
        [$user, $client] = $this->granted();
        $this->get('/oauth/authorize?'.$this->authorization($client));
        $this->get('/login');
        $this->post('/login', ['email' => $user->email, 'password' => self::PASSWORD]);
        Auth::forgetGuards();
        app(OAuthClientGrantService::class)->revoke((string) $user->getKey(), (string) $client->getKey());

        $redirect = $this->signInByEmailedCode($user);

        $this->get($redirect)->assertRedirect(route('auth-manager.home'));
    }

    /** @return array{User, Client} */
    private function granted(): array
    {
        $user = User::factory()->create(['email' => 'person@example.test', 'password' => self::PASSWORD, 'user_role' => 'user', 'email_verified_at' => null]);
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Example Application', [self::CALLBACK]);
        $application = RegisteredApplication::create(['key' => 'example-app', 'name' => 'Example Application', 'launch_url' => self::LAUNCH, 'enabled' => true]);
        $application->clients()->attach($client->getKey());
        app(OAuthClientGrantService::class)->grant((string) $user->getKey(), (string) $client->getKey());

        return [$user, $client];
    }

    private function authorization(Client $client): string
    {
        return http_build_query([
            'client_id' => (string) $client->getKey(),
            'redirect_uri' => self::CALLBACK,
            'response_type' => 'code',
            'scope' => 'identity:read',
            'state' => 'state-value',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', str_repeat('v', 64), true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
        ]);
    }

    private function signInByEmailedCode(User $user): string
    {
        $this->postJson('/login/email-code', ['email' => $user->email])->assertOk();
        $attempt = Mail::sent(TwoFactorLoginMail::class)->last()->attempt;
        $verify = $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $attempt->token, 'code' => $attempt->code])->assertOk();
        $this->assertAuthenticatedAs($user);

        return (string) $verify->json('redirect');
    }
}
