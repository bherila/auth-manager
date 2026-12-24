<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\AuthManager\Models\EmergencyAccessDesignation;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Support\Collection;
use Illuminate\Validation\ValidationException;

/**
 * The emergency-access invariant (docs/federation.md, "Emergency access"): while any `required`
 * sign-in rule exists, at least one designated emergency-access administrator must be able to sign
 * in locally. Such an account is active, holds provider-administrator authority, is not a test
 * login and has no linked upstream identity.
 *
 * Callers hold the directory lock ({@see ProviderAdministrators::lockDirectory()}).
 */
final class EmergencyAccessGuard
{
    /** @return list<int> */
    public function designatedIds(): array
    {
        return EmergencyAccessDesignation::query()->orderBy('user_id')->pluck('user_id')
            ->map(static fn (mixed $id): int => (int) $id)->values()->all();
    }

    public function isDesignated(User $user): bool
    {
        return EmergencyAccessDesignation::query()->where('user_id', $user->getKey())->exists();
    }

    public function requiredRuleExists(): bool
    {
        return SignInRule::query()->where('mode', SignInRule::MODE_REQUIRED)->exists();
    }

    /**
     * The designated accounts among `$users` that can sign in locally.
     *
     * @param  Collection<int, User>  $users
     * @return Collection<int, User>
     */
    public function localAdministrators(Collection $users): Collection
    {
        $designated = $this->designatedIds();
        if ($designated === []) {
            return collect();
        }
        $linked = LinkedIdentity::query()->active()->whereIn('user_id', $designated)->pluck('user_id')
            ->map(static fn (mixed $id): int => (int) $id)->all();

        return $users->filter(static fn (User $user): bool => in_array((int) $user->getKey(), $designated, true)
            && ! in_array((int) $user->getKey(), $linked, true)
            && self::eligible($user))->values();
    }

    /** Whether an account may hold the designation at all, its links aside. */
    public static function eligible(User $user): bool
    {
        return $user->canLogin() && $user->hasRole('admin') && ! $user->isTestLogin();
    }

    /**
     * Refuse a change that would leave a `required` rule with no designated emergency-access
     * administrator able to sign in locally.
     *
     * @param  Collection<int, User>  $users
     * @param  'demoted'|'disabled'|'deleted'|'removed'  $action
     */
    public function preserve(Collection $users, User $target, string $action): void
    {
        if (! $this->requiredRuleExists()) {
            return;
        }
        $local = $this->localAdministrators($users);
        if ($local->contains(static fn (User $user): bool => $user->getKey() === $target->getKey())
            && $local->count() <= 1) {
            throw ValidationException::withMessages(['user' => match ($action) {
                'demoted' => __('The last designated emergency-access administrator cannot be demoted while a required sign-in rule exists.'),
                'disabled' => __('The last designated emergency-access administrator cannot be disabled while a required sign-in rule exists.'),
                'deleted' => __('The last designated emergency-access administrator cannot be deleted while a required sign-in rule exists.'),
                default => __('The last designated emergency-access administrator cannot be removed while a required sign-in rule exists.'),
            }]);
        }
    }
}
