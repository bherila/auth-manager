<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\Auth\Contracts\AuthAuditLogger;
use BWH\Auth\Http\Controllers\TwoFactorController;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\Auth\Support\Translation;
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
    /** The package's `size:6` rule, which counts characters. */
    private const CODE_LENGTH = 6;

    private const WRONG_CODE = 'The verification code is incorrect. Please try again.';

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
     * A code-only challenge takes each typed code from its account's allowance
     * ({@see TypedCodeBudget}) before anything is compared. With none left the code is answered
     * here as the package answers a wrong one, and is never compared, so it costs the challenge
     * nothing: the link in the same email still finishes the sign-in.
     */
    private function withinTypedCodeBudget(Request $request, string $token, Closure $next): Response
    {
        // A value the package turns away for its shape was never a guess at a code.
        $code = $request->input('code');
        if (! is_string($code) || mb_strlen($code) !== self::CODE_LENGTH) {
            return $next($request);
        }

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
            return $budget->take($request, $user) ? $next($request) : $this->wrongCode($request, $user, $attempt);
        } finally {
            $lock->release();
        }
    }

    /**
     * The package's own answer to a wrong code that leaves the challenge standing: its audit
     * entry, status, body and redirect (TwoFactorController::failure()).
     */
    private function wrongCode(Request $request, User $user, TwoFactorAttempt $attempt): Response
    {
        app(AuthAuditLogger::class)->twoFactorLoginFailed($request, $user, $attempt, self::WRONG_CODE);

        if ($request->expectsJson()) {
            return response()->json(['success' => false, 'message' => self::WRONG_CODE], 422);
        }

        return redirect(config('bherila-auth.two_factor.login_url', '/login'))->withErrors(['code' => Translation::of(self::WRONG_CODE)]);
    }
}
