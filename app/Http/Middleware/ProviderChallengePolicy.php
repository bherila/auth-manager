<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\Auth\Http\Controllers\TwoFactorController;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\TypedCodeBudget;
use Closure;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Illuminate\Support\Facades\Cache;
use Symfony\Component\HttpFoundation\Response;

/**
 * The provider handles resends itself. Serialize package verification per challenge, and hold
 * code-only challenges to their account's allowance of typed codes.
 */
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
            return $this->withinTypedCodeBudget($request, $token, $next);
        } finally {
            $lock->release();
        }
    }

    /**
     * A code-only challenge spends its account's allowance of typed codes ({@see TypedCodeBudget})
     * before the package compares anything. With none left the submitted code is replaced by one
     * that cannot match, so the package gives its own wrong-code answer, counts it against the
     * challenge and audits it exactly as it would any other wrong code.
     */
    private function withinTypedCodeBudget(Request $request, string $token, Closure $next): Response
    {
        $attempt = TwoFactorAttempt::where('token', TwoFactorAttempt::tokenIndex($token))->first();
        $user = $attempt?->isValid() ? $attempt->getRelationValue('user') : null;
        $budget = app(TypedCodeBudget::class);

        if (! $attempt instanceof TwoFactorAttempt || ! $user instanceof User || ! $budget->isCodeOnly($attempt)) {
            return $next($request);
        }

        // Every challenge of one account shares the allowance, so they take from it in turn.
        $lock = $budget->lock($user);
        try {
            $lock->block(10);
        } catch (LockTimeoutException) {
            return response()->json(['message' => 'Verification already in progress. Please wait.'], 429, ['Retry-After' => '1']);
        }

        try {
            if (! $budget->take($request, $user)) {
                $request->merge(['code' => TypedCodeBudget::NEVER_A_CODE]);
            }

            return $next($request);
        } finally {
            $lock->release();
        }
    }
}
