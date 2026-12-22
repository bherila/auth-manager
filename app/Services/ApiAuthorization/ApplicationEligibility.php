<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

use BWH\Auth\OAuth\DelegatedAccess\DelegatedAccessException;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\DelegatedAccess\DelegatedAccessTransport;
use Closure;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Throwable;

/**
 * Asks the API's application whether a person may use it, when the catalog says the application
 * decides (`user_access: application`; docs/api-authorization.md, section 3).
 *
 * Every issuer goes through here for every API; one the provider decides alone is allowed without
 * asking anyone. The provider's own records are {@see AgentAccess::eligible()}, checked by the caller.
 * Never call this inside a database transaction (it waits on the network), nor from introspection,
 * whose caller is the application itself.
 */
final readonly class ApplicationEligibility
{
    private const CACHE_SECONDS = 60;

    /** Questions about one person a minute, so nobody can spend an application's whole budget. */
    private const PER_PERSON = 30;

    public function __construct(private DelegatedAccessTransport $transport) {}

    /** @param  array<string, mixed>  $api  the API's catalog entry */
    public static function decides(array $api): bool
    {
        return ($api['policy']['user_access'] ?? null) === 'application';
    }

    /**
     * @param  array<string, mixed>  $target
     * @param  list<string>  $scopes
     */
    public function fresh(User $user, array $target, array $scopes): EligibilityDecision
    {
        return EligibilityDecision::from($user, $target, $scopes, self::decides($target['definition'])
            ? $this->ask($user, $target, $scopes) : self::everything($scopes));
    }

    /**
     * As {@see fresh()}, reusing an allowance of all these scopes given in the last minute, so a
     * burst of refreshes is one call. A refusal or a narrowing is never kept.
     *
     * @param  array<string, mixed>  $target
     * @param  list<string>  $scopes
     */
    public function forRefresh(User $user, array $target, array $scopes): EligibilityDecision
    {
        $store = config('auth-manager.api_eligibility.cache_store');
        if (! is_string($store) || ! self::decides($target['definition'])) {
            return $this->fresh($user, $target, $scopes);
        }
        $key = 'auth-manager-api:'.hash('sha256', config('auth-manager.issuer')).':'.$target['api'].':eligibility:'
            .hash('sha256', json_encode([$target['resource'], $user->providerSubject(), $scopes], JSON_THROW_ON_ERROR));
        if ($this->tryCache(static fn (): bool => Cache::store($store)->get($key) === true)) {
            return EligibilityDecision::from($user, $target, $scopes, self::everything($scopes));
        }
        $decision = $this->fresh($user, $target, $scopes);
        if ($decision->answered && $decision->withheld() === []) {
            $this->tryCache(static fn (): bool => Cache::store($store)->put($key, true, self::CACHE_SECONDS));
        }

        return $decision;
    }

    /**
     * @param  list<string>  $scopes
     * @return array{allowed_scopes: list<string>, reason: null}
     */
    private static function everything(array $scopes): array
    {
        return ['allowed_scopes' => $scopes, 'reason' => null];
    }

    /**
     * The application's answer, or null for anything short of a valid one.
     *
     * @param  array<string, mixed>  $target
     * @param  list<string>  $scopes
     * @return array{allowed_scopes: list<string>, reason: string|null}|null
     */
    private function ask(User $user, array $target, array $scopes): ?array
    {
        $application = $target['definition']['application'];
        try {
            $budget = 'api-eligibility:'.hash('sha256', config('auth-manager.issuer')).':'.$application;
            if (! RateLimiter::attempt($budget.':'.hash('sha256', $user->providerSubject()), self::PER_PERSON, static fn (): bool => true, 60)
                || ! RateLimiter::attempt($budget, (int) config('auth-manager.api_eligibility.per_minute', 600), static fn (): bool => true, 60)) {
                throw new DelegatedAccessException('over_the_limit');
            }

            return $this->transport->eligibility($application, $user->providerSubject(), $target['api'], $target['resource'], $scopes);
        } catch (Throwable $failure) {
            $this->warn($application, 'An application gave no usable eligibility answer; its API issues no tokens until it does.', [
                'application' => $application, 'outcome' => $failure instanceof DelegatedAccessException ? $failure->outcome : $failure::class,
            ]);

            return null;
        }
    }

    /** A cache that cannot be used is a miss: the application is asked instead. */
    private function tryCache(Closure $use): bool
    {
        try {
            return $use();
        } catch (Throwable) {
            $this->warn('cache', 'The API cache store is unavailable; every refresh asks the application.');

            return false;
        }
    }

    /**
     * At most once a minute per subject: an outage would otherwise log every refresh.
     *
     * @param  array<string, string>  $context
     */
    private function warn(string $about, string $message, array $context = []): void
    {
        try {
            RateLimiter::attempt('api-eligibility-warning:'.$about, 1, static fn () => Log::warning($message, $context), 60);
        } catch (Throwable) {
            Log::warning($message, $context);
        }
    }
}
