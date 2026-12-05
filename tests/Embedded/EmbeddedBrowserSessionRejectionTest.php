<?php

namespace Tests\Embedded;

use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\Mount;
use Illuminate\Session\Middleware\AuthenticateSession;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use ReflectionProperty;

/**
 * A provider browser session Laravel's password-hash check rejects (a stale session hash,
 * or a remember-me cookie minted for an older password) goes to the provider's own
 * sign-in page, as a guest of the provider's `auth` middleware does, never to the host's.
 */
class EmbeddedBrowserSessionRejectionTest extends EmbeddedTestCase
{
    private const PASSWORD = 'synthetic embedded password';

    protected function tearDown(): void
    {
        // The host's redirect callback is process-wide static state.
        (new ReflectionProperty(AuthenticateSession::class, 'redirectToCallback'))->setValue(null, null);

        parent::tearDown();
    }

    /** @return array<string, array{bool}> */
    public static function hostCallbacks(): array
    {
        return ['host login route only' => [false], 'host redirect callback' => [true]];
    }

    #[DataProvider('hostCallbacks')]
    public function test_a_stale_session_password_hash_redirects_to_the_provider_login(bool $hostCallback): void
    {
        $this->hostRedirectCallback($hostCallback);
        [$user] = $this->grantedClient(self::PASSWORD);
        $session = $this->signIn(remember: false);
        $this->freshRequest()->withCookie('auth_manager_session', $session)->get('/auth/settings')->assertOk();
        $this->changePassword($user);

        $response = $this->freshRequest()->withCookie('auth_manager_session', $session)->get('/auth/settings')
            ->assertRedirect(self::HOST.'/auth/login');
        $this->assertProviderOnlyRejection($response);
    }

    /**
     * A remember-me cookie restores the person, but the provider session it arrives with holds
     * another password's hash: Laravel's session check rejects it, through the recaller path.
     */
    #[DataProvider('hostCallbacks')]
    public function test_a_remembered_session_with_a_stale_password_hash_redirects_to_the_provider_login(bool $hostCallback): void
    {
        $this->hostRedirectCallback($hostCallback);
        $this->grantedClient(self::PASSWORD);
        $signedIn = $this->signInResponse(remember: true);
        $name = auth(Mount::EMBEDDED_GUARD)->getRecallerName();
        $recaller = $signedIn->getCookie($name);
        $this->assertNotNull($recaller);
        $session = $this->providerSession($signedIn);
        app(EmbeddedContext::class)->run(function () use ($session): void {
            $store = app('session')->driver();
            $store->setId($session);
            $store->start();
            // Only the recaller can sign this session in now.
            $store->forget(auth(Mount::EMBEDDED_GUARD)->getName());
            $store->put('password_hash_'.Mount::EMBEDDED_GUARD, str_repeat('0', 64));
            $store->save();
        });

        $response = $this->freshRequest()->withCookie('auth_manager_session', $session)
            ->withCookie($name, (string) $recaller->getValue())->get('/auth/settings')
            ->assertRedirect(self::HOST.'/auth/login');
        $this->assertProviderOnlyRejection($response);
    }

    /**
     * A remember-me cookie minted for an older password restores no one: Laravel's guard
     * checks its hash before the session check runs. The person is then a guest of the
     * provider's own `auth` middleware, which also ends at the provider's login.
     */
    #[DataProvider('hostCallbacks')]
    public function test_a_remember_cookie_for_an_older_password_redirects_to_the_provider_login(bool $hostCallback): void
    {
        $this->hostRedirectCallback($hostCallback);
        [$user] = $this->grantedClient(self::PASSWORD);
        $signedIn = $this->signInResponse(remember: true);
        $name = auth(Mount::EMBEDDED_GUARD)->getRecallerName();
        $recaller = $signedIn->getCookie($name);
        $this->assertNotNull($recaller);
        $this->changePassword($user);

        $response = $this->freshRequest()->withCookie($name, (string) $recaller->getValue())->get('/auth/settings')
            ->assertRedirect(self::HOST.'/auth/login');
        $this->assertProviderOnlyRejection($response);
    }

    public function test_a_rejected_json_request_still_gets_a_401(): void
    {
        $this->hostRedirectCallback(true);
        [$user] = $this->grantedClient(self::PASSWORD);
        $session = $this->signIn(remember: false);
        $this->changePassword($user);

        $this->freshRequest()->withCookie('auth_manager_session', $session)->getJson('/auth/settings')
            ->assertUnauthorized()->assertHeaderMissing('Location');
        $this->assertFalse(auth(Mount::EMBEDDED_GUARD)->check());
    }

    private function hostRedirectCallback(bool $enabled): void
    {
        if ($enabled) {
            // As a host's bootstrap/app.php redirectGuestsTo() sets it, for every guard.
            AuthenticateSession::redirectUsing(static fn (): string => self::HOST.'/login');
        }
    }

    private function signIn(bool $remember): string
    {
        return $this->providerSession($this->signInResponse($remember));
    }

    private function signInResponse(bool $remember): TestResponse
    {
        $session = $this->providerSession($this->freshRequest()->get('/auth/login')->assertOk());

        return $this->freshRequest()->withCookie('auth_manager_session', $session)
            ->post('/auth/login', ['email' => 'person@example.test', 'password' => self::PASSWORD, 'remember' => $remember ? '1' : '0'])
            ->assertRedirect(self::HOST.'/auth');
    }

    private function changePassword(User $user): void
    {
        app(EmbeddedContext::class)->run(static fn () => $user->forceFill(['password' => 'a different synthetic password'])->save());
    }

    private function assertProviderOnlyRejection(TestResponse $response): void
    {
        $this->assertFalse(auth(Mount::EMBEDDED_GUARD)->check());
        // The host's session and guard are untouched: no host cookie, no host sign-in.
        $this->assertNull($response->getCookie('host_session'));
        $this->assertGuest('web');
        $this->freshRequest()->get('/')->assertOk()->assertSee('host home');
    }
}
