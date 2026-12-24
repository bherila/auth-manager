<?php

namespace BWH\AuthManager\Http\Middleware;

use Closure;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class EnsureOAuthSessionIsFullyAuthenticated
{
    public function handle(Request $request, Closure $next): Response
    {
        $prompts = $request->string('prompt')
            ->explode(' ')
            ->map(static fn (string $prompt): string => trim($prompt))
            ->filter();

        abort_if($prompts->contains('none'), 400, __('Silent authorization is not supported.'));

        $pendingUserKey = (string) config(
            'bherila-auth.two_factor.session_user_key',
            'bherila_auth_2fa_user_id',
        );

        // A half-finished code step goes back to the sign-in page, which shows that step or
        // clears it once expired. Refusing here left the browser with no way forward.
        if ($request->session()->has($pendingUserKey) || $request->user() === null) {
            throw new AuthenticationException(guards: [config('auth.defaults.guard')], redirectTo: route('auth-manager.login'));
        }

        return $next($request);
    }
}
