<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\User;
use Illuminate\Contracts\Cache\Lock;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\RateLimiter;
use Throwable;

/**
 * How many wrong typed codes an account may take when the emailed code is its only factor.
 *
 * Each challenge already ends after a few wrong codes, but a new challenge costs nothing to ask
 * for, so the count that matters is the account's: ten an hour and thirty a day by default,
 * whichever address or browser they come from. Once it is used up, typed codes for the account's
 * code-only challenges are answered as wrong codes, right or not, until the window passes. A code
 * turned away is never compared, so it costs the challenge nothing: challenges are still issued
 * and the link in every email still signs the person in, so nobody can be kept out of an account
 * by someone else's guessing. A password or passkey sign-in is not
 * touched, and a completed sign-in gives the whole allowance back.
 *
 * The counters live in the limiter's cache store, like the per-challenge count they sit behind.
 */
final class TypedCodeBudget
{
    public const AUDIT_EVENT = 'two_factor_typed_codes_paused';

    private const WINDOWS = ['hour' => 3600, 'day' => 86400];

    /**
     * Remember that a challenge followed a password. One not remembered is treated as code-only,
     * so losing the cache narrows what is accepted, never widens it.
     */
    public function followsPassword(TwoFactorAttempt $attempt): void
    {
        try {
            Cache::put($this->passwordKey((string) $attempt->getAttribute('token')), true, $attempt->expires_at ?? now()->addMinutes(15));
        } catch (Throwable $exception) {
            // The challenge was issued and stands; unremembered, it is held to the allowance.
            report($exception);
        }
    }

    public function isCodeOnly(TwoFactorAttempt $attempt): bool
    {
        return Cache::get($this->passwordKey((string) $attempt->getAttribute('token'))) !== true;
    }

    /**
     * Take one typed code from the account's allowance, before the code is compared. False when
     * there was none left: the caller must then answer as for a wrong code without comparing. Call it holding
     * {@see lock()} so two submissions cannot both take the last one.
     */
    public function take(Request $request, User $user): bool
    {
        foreach (self::WINDOWS as $window => $seconds) {
            $key = $this->key($window, $user);
            if (RateLimiter::tooManyAttempts($key, $this->limit($window))) {
                // One entry per window, written by the first code turned away.
                if (Cache::add($key.':noted', true, max(1, RateLimiter::availableIn($key)))) {
                    $this->audit($request, $user, $window);
                }

                return false;
            }
        }

        foreach (self::WINDOWS as $window => $seconds) {
            RateLimiter::hit($this->key($window, $user), $seconds);
        }

        return true;
    }

    /** A sign-in finished: the account's allowance starts again. */
    public function restore(User $user): void
    {
        try {
            foreach (array_keys(self::WINDOWS) as $window) {
                RateLimiter::clear($this->key($window, $user));
                Cache::forget($this->key($window, $user).':noted');
            }
        } catch (Throwable $exception) {
            // The sign-in is complete whatever the cache does; the allowance returns with its window.
            report($exception);
        }
    }

    public function lock(User $user): Lock
    {
        return Cache::lock('auth-manager:typed-code-budget:'.$user->getKey(), 120);
    }

    private function limit(string $window): int
    {
        return max(1, (int) config('auth-manager.sign_in.code_only_wrong_codes.'.$window, $window === 'hour' ? 10 : 30));
    }

    private function key(string $window, User $user): string
    {
        return 'auth-manager:typed-code-budget:'.$window.':'.$user->getKey();
    }

    private function passwordKey(string $token): string
    {
        return 'auth-manager:challenge-follows-password:'.hash('sha256', $token);
    }

    private function audit(Request $request, User $user, string $window): void
    {
        AuthAuditLog::create([
            'user_id' => $user->getKey(),
            'acting_user_id' => null,
            'email' => $user->email,
            'event' => self::AUDIT_EVENT,
            'auth_method' => 'email_code',
            'succeeded' => false,
            'ip_address' => ClientIp::resolve($request),
            'user_agent' => $request->userAgent(),
            'session_id' => null,
            'metadata' => ['window' => $window, 'limit' => $this->limit($window)],
        ]);
    }
}
