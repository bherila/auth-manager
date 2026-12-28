<?php

namespace BWH\AuthManager\Services;

use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\Federation\EmergencyAccessGuard;
use BWH\AuthManager\Services\Invitations\RequestingClient;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

/** Shared lock order and recovery invariant for HTTP and operator role mutations. */
final class ProviderAdministrators
{
    public const CONFIRMATION_KEY = 'provider_administration_confirmation';

    public function __construct(private readonly OAuthTokenRevocationService $tokens, private readonly ApplicationAccessLists $lists) {}

    /** @return Collection<int, User> */
    public function lockDirectory(): Collection
    {
        // Locking reads see the latest committed roles under MariaDB repeatable-read.
        // Every operation that can remove an administrator follows this order.
        return User::withTrashed()->orderBy('id')->lockForUpdate()->get();
    }

    /** @param Collection<int, User> $users */
    public function target(Collection $users, User $target): User
    {
        $locked = $users->first(static fn (User $user): bool => $user->getKey() === $target->getKey());
        abort_unless($locked instanceof User && ! $locked->trashed(), 404);
        // Kept only to hold its address and subject: nothing about it is managed any more.
        abort_if($locked->isMerged(), 409, __('This account was merged into another. Manage the account that was kept.'));

        return $locked;
    }

    /**
     * @param  Collection<int, User>  $users
     * @param  string|null  $refusal  what to say when `$recent` is asked for and missing
     */
    public function actor(Collection $users, User $actor, Request $request, bool $recent = false, ?string $refusal = null): User
    {
        $locked = $users->first(static fn (User $user): bool => $user->getKey() === $actor->getKey());
        abort_unless($locked instanceof User && $locked->canLogin() && $locked->hasRole('admin'), 403, __('Active provider-administrator authority is required.'));
        abort_unless((int) $actor->credential_version === (int) $locked->credential_version, 409, __('Your provider authority changed. Reload and sign in again.'));
        if ($request->hasSession()) {
            $version = $request->session()->get(EnsureCredentialVersion::SESSION_KEY);
            abort_unless($version === (int) $locked->credential_version, 409, __('Your session changed. Reload and sign in again.'));
        }
        if ($recent) {
            if ($this->freshUntil($request, $locked) === null) {
                FreshSignIn::refuse(FreshSignIn::ADMIN, $refusal ?? __('Sign in again before changing provider-administrator authority.'));
            }
        }

        return $locked;
    }

    /**
     * Until when this session may make changes that need a recent sign-in, or null when it can't
     * now: a sign-in by this person within {@see FreshSignIn::seconds()}, or an administration
     * proof recorded for their current credential version (a fresh upstream sign-in for a
     * federated administrator, docs/federation.md).
     */
    public function freshUntil(Request $request, User $person): ?int
    {
        if (! $request->hasSession()) {
            return null;
        }
        $confirmed = $request->session()->get(self::CONFIRMATION_KEY);
        $confirmedUntil = is_array($confirmed) && ($confirmed['user_id'] ?? null) === (string) $person->id
            && ($confirmed['credential_version'] ?? null) === (int) $person->credential_version
            ? FreshSignIn::until($confirmed['authenticated_at'] ?? null) : null;

        return FreshSignIn::later($confirmedUntil, RequireRecentPasskeyAuthentication::signedInUntil($request, $person));
    }

    /** Record the administration proof for this person's current credential version. */
    public function recordConfirmation(Request $request, User $person, int $authenticatedAt): void
    {
        $request->session()->put(self::CONFIRMATION_KEY, [
            'user_id' => (string) $person->id,
            'credential_version' => (int) $person->credential_version,
            'authenticated_at' => $authenticatedAt,
        ]);
    }

    /**
     * The actor of an access-list change: a provider administrator on the provider's own pages, or,
     * through an application's client ({@see RequestingClient}), any person who may still sign in,
     * since the application decided before calling.
     *
     * @param  Collection<int, User>  $users
     */
    public function actorOrApplicationPerson(Collection $users, User $actor, Request $request, ?RequestingClient $via): User
    {
        if ($via === null) {
            return $this->actor($users, $actor, $request);
        }
        $locked = $users->first(static fn (User $user): bool => $user->getKey() === $actor->getKey());
        abort_unless($locked instanceof User && $locked->canLogin(), 403);

        return $locked;
    }

    /**
     * @param  Collection<int, User>  $users
     * @param  'demoted'|'disabled'|'deleted'  $action
     */
    public function preserveRecoveryAdministrator(Collection $users, User $target, string $action): void
    {
        // While a required sign-in rule exists, one designated emergency-access administrator must
        // still be able to sign in locally (docs/federation.md).
        app(EmergencyAccessGuard::class)->preserve($users, $target, $action);
        if ($target->canLogin() && $target->hasRole('admin')
            && $users->filter(static fn (User $user): bool => $user->canLogin() && $user->hasRole('admin'))->count() <= 1) {
            throw ValidationException::withMessages(['user' => match ($action) {
                'demoted' => __('The last active provider administrator cannot be demoted.'),
                'disabled' => __('The last active provider administrator cannot be disabled.'),
                default => __('The last active provider administrator cannot be deleted.'),
            }]);
        }
    }

    public function revision(User $user): string
    {
        return hash('sha256', json_encode([
            (string) $user->getKey(), $user->name, $user->email, $user->roleNames(), $user->disabled_at?->toISOString(),
            $user->deleted_at?->toISOString(), (int) $user->credential_version,
        ], JSON_THROW_ON_ERROR));
    }

    public function expectRevision(User $user, ?string $expected): void
    {
        abort_unless($expected === null || hash_equals($this->revision($user), $expected), 409, __('This directory account changed. Reload its current state before trying again.'));
    }

    /** Call while the target row is locked, after applying its new role list. */
    public function invalidateAuthority(User $user): void
    {
        $user->forceFill(['credential_version' => (int) $user->credential_version + 1, 'remember_token' => null])->save();
        $this->tokens->forSubject((string) $user->getKey());
        DB::table('sessions')->where('user_id', $user->getKey())->delete();
        DB::table('trusted_devices')->where('user_id', $user->getKey())->delete();
        DB::table(config('bherila-auth.two_factor.table', 'auth_two_factor_attempts'))->where('user_id', $user->getKey())->delete();
        DB::table('password_reset_tokens')->where('email', $user->email)->delete();
        // Every role change passes through here: the built-in Administrators principal of each
        // access list follows the role as it is now.
        foreach ($this->lists->governed() as $application) {
            $this->lists->reconcilePerson((string) $user->getKey(), $application);
        }
    }
}
