<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\Auth\Http\Controllers\TwoFactorController;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Illuminate\Support\Facades\Cache;
use Symfony\Component\HttpFoundation\Response;

/** The provider handles resends itself. Serialize package verification per challenge. */
final class ProviderChallengePolicy
{
    public function handle(Request $request, Closure $next): Response
    {
        $route = $request->route();
        if (! $route instanceof Route || $route->getControllerClass() !== TwoFactorController::class) {
            return $next($request);
        }

        // Both provider sign-in flows have their own issuance policy. Never
        // let this unused package handler make a decision about a challenge.
        abort_if($route->getActionMethod() === 'resend', 404);

        $token = $request->input('attempt_token');
        if ($route->getActionMethod() !== 'verify' || ! is_string($token) || $token === '') {
            return $next($request);
        }

        // Acquire before the package loads the challenge. It commits its
        // attempt count and any terminal invalidation before we release.
        $lock = Cache::lock('auth-manager:verify:'.hash('sha256', $token), 120);
        if (! $lock->get()) {
            return response()->json(['message' => 'Verification already in progress. Please wait.'], 429, ['Retry-After' => '1']);
        }

        try {
            return $next($request);
        } finally {
            $lock->release();
        }
    }
}
