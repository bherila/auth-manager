<?php

namespace BWH\AuthManager\Http\Middleware;

use Closure;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Http\Request;
use Illuminate\Session\Middleware\AuthenticateSession;

/** Apply Laravel's password-hash session check only to a real browser-session guard. */
final class AuthenticateBrowserSession extends AuthenticateSession
{
    private ?StatefulGuard $browserGuard = null;

    private ?string $browserGuardName = null;

    public function handle($request, Closure $next)
    {
        // Some OAuth identity routes use the web middleware stack but authenticate
        // through Passport. TokenGuard has no recaller/session logout methods;
        // token generation and revocation checks protect that separate boundary.
        $guard = $this->auth->guard();
        if (! $guard instanceof StatefulGuard) {
            return $next($request);
        }

        $this->browserGuard = $guard;
        $this->browserGuardName = $this->auth->getDefaultDriver();
        // Keep Laravel's before/after checks bound to this browser guard while
        // downstream handlers receive the real request and may select an API principal.
        $browser = clone $request;
        $browser->setUserResolver(static fn () => $guard->user());
        try {
            return parent::handle($browser, static fn () => $next($request));
        } finally {
            $this->browserGuard = null;
            $this->browserGuardName = null;
        }
    }

    /**
     * A rejected browser session goes to this provider's own sign-in page, as with the
     * provider's `auth` middleware. Laravel's redirect callback is process-wide; embedded,
     * it belongs to the host and would send the person to the host's login instead.
     * JSON requests still get a 401.
     */
    protected function redirectTo(Request $request): string
    {
        return route('auth-manager.login');
    }

    protected function guard()
    {
        return $this->browserGuard ?? parent::guard();
    }

    protected function storePasswordHashInSession($request)
    {
        // Laravel also writes the hash after the downstream handler returns. If
        // that handler selected Passport, never copy its principal/hash into the
        // browser session or create a password_hash_api key.
        if ($this->auth->getDefaultDriver() !== $this->browserGuardName
            || $this->auth->guard() !== $this->browserGuard) {
            return;
        }

        parent::storePasswordHashInSession($request);
    }
}
