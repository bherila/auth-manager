<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderTypes;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Services\RecoveryHighWater;
use Carbon\CarbonInterface;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use LogicException;

/**
 * Upstream identities linked to local accounts (docs/federation.md, "Linked identities").
 *
 * A link binds an issuer and upstream subject, compared byte for byte, to one account. It never
 * changes the account's own subject, grants or roles. An account has at most one link per provider
 * and a pair at most one account. A link is retired, never deleted, so a pair whose account or
 * provider is gone resolves to nothing until an administrator binds it again explicitly.
 *
 * A link is created by an administrator's binding ({@see bind()}) or by the account owner after an
 * upstream sign-in in the same browser and a fresh local sign-in ({@see linkAfterUpstreamSignIn()}).
 * {@see AutomaticLinking} is the one exception, off unless the deployment and the rule both allow it.
 */
final class LinkedIdentities
{
    public function __construct(
        private readonly ProviderAdministrators $administrators,
        private readonly EmergencyAccessGuard $emergencyAccess,
        private readonly FederationAudit $audit,
    ) {}

    /** Whether `$subject` may be stored as an upstream subject of a provider of `$type`. */
    public static function validSubject(string $type, string $subject): bool
    {
        // Printable ASCII, bounded, for every type: refused when longer, never truncated.
        return preg_match('/\A[\x21-\x7E]{1,'.LinkedIdentity::MAX_SUBJECT_BYTES.'}\z/', $subject) === 1
            && (app(ProviderTypes::class)->find($type)?->validSubject($subject) ?? true);
    }

    /** The account an issuer + subject pair is linked to, compared byte for byte, or null. */
    public function resolve(string $issuer, string $subject): ?User
    {
        $this->requireCurrentDirectory();
        $link = LinkedIdentity::query()->active()->with('provider')
            ->where('issuer', $issuer)->where('upstream_subject', $subject)->get()
            ->first(static fn (LinkedIdentity $link): bool => hash_equals($link->issuer, $issuer)
                && hash_equals($link->upstream_subject, $subject));
        if (! $link instanceof LinkedIdentity || ! $link->provider instanceof IdentityProvider
            || ! hash_equals($link->provider->issuer, $issuer)) {
            return null;
        }
        $user = User::query()->find($link->user_id);

        return $user instanceof User && $user->canLogin() ? $user : null;
    }

    /**
     * The active link of a provider for an issuer + subject pair, compared byte for byte, or null.
     * The provider's current issuer must still be the pair's.
     */
    public function activeLink(IdentityProvider $provider, string $issuer, string $subject): ?LinkedIdentity
    {
        $this->requireCurrentDirectory();
        if (! hash_equals($provider->issuer, $issuer)) {
            return null;
        }
        $link = LinkedIdentity::query()->active()
            ->where('identity_provider_id', $provider->getKey())
            ->where('issuer', $issuer)->where('upstream_subject', $subject)->get()
            ->first(static fn (LinkedIdentity $link): bool => hash_equals($link->issuer, $issuer)
                && hash_equals($link->upstream_subject, $subject));

        return $link instanceof LinkedIdentity ? $link : null;
    }

    /**
     * Confirm a link is still active for a sign-in through it and record that sign-in, under the
     * locks unlinking takes in the same order (the account, then the link). Returns the account as
     * read under that lock, whose credential generation the new session must carry: an unlink that
     * commits later advances it and so ends the session at its next request. Null when the link was
     * retired or rebound since it was found. An account that cannot sign in is returned unrecorded.
     */
    public function lockForSignIn(LinkedIdentity $link, IdentityProvider $provider): ?User
    {
        $this->requireCurrentDirectory();

        return DB::transaction(function () use ($link, $provider): ?User {
            $user = $link->user_id === null ? null : User::query()->whereKey($link->user_id)->lockForUpdate()->first();
            $locked = LinkedIdentity::query()->whereKey($link->getKey())->lockForUpdate()->first();
            $lockedProvider = IdentityProvider::query()->whereKey($provider->getKey())->lockForUpdate()->first();
            if (! $user instanceof User || ! $locked instanceof LinkedIdentity || $locked->retired_at !== null
                || $locked->user_id !== (int) $user->getKey()
                || (int) $locked->identity_provider_id !== (int) $provider->getKey()
                || ! $lockedProvider instanceof IdentityProvider || ! $lockedProvider->enabled
                || ! hash_equals($lockedProvider->issuer, $locked->issuer)
                || ! hash_equals($link->issuer, $locked->issuer)
                || ! hash_equals($link->upstream_subject, $locked->upstream_subject)) {
                return null;
            }
            $required = app(FederationPolicy::class)->required($user);
            if (($required && $required->identity_provider_id !== (int) $provider->getKey())
                || app(EmergencyAccessGuard::class)->isDesignated($user)
                || (int) ($provider->revision ?? 1) !== $lockedProvider->revision) {
                return null;
            }
            if ($user->canLogin()) {
                $this->recordUpstreamSignIn($locked, now());
                if ($lockedProvider->tested_at === null) {
                    $lockedProvider->forceFill(['tested_at' => now()])->save();
                }
            }

            return $user;
        }, 3);
    }

    /**
     * Whether an issuer + subject pair has ever been linked, including a retired link. A claimed
     * pair is never taken over by its owner's own linking: only an administrator's binding does.
     */
    public function claimed(string $issuer, string $subject): bool
    {
        return LinkedIdentity::query()->where('issuer', $issuer)->where('upstream_subject', $subject)->get()
            ->contains(static fn (LinkedIdentity $link): bool => hash_equals($link->issuer, $issuer)
                && hash_equals($link->upstream_subject, $subject));
    }

    /**
     * The account owner's own link (`linked_by` `self`) of the upstream identity this browser just
     * signed in as. The caller has checked the owner's fresh local sign-in and that the upstream
     * sign-in completed in this browser ({@see FederatedSignIn::pendingLink()}). Refused for a test
     * login, an emergency-access administrator, an account already linked at this provider and a pair
     * that was ever linked, retired links included. Adds a sign-in method and removes none.
     */
    public function linkAfterUpstreamSignIn(Request $request, User $owner, IdentityProvider $provider, string $issuer, string $subject, ?string $verifiedEmail, CarbonInterface $authenticatedAt): LinkedIdentity
    {
        $this->requireCurrentDirectory();

        return DB::transaction(function () use ($request, $owner, $provider, $issuer, $subject, $verifiedEmail, $authenticatedAt): LinkedIdentity {
            // The order every designation and administrator change takes, so neither can slip past this.
            $users = $this->administrators->lockDirectory();
            $locked = $this->administrators->target($users, $owner);
            abort_unless($locked->canLogin(), 403);
            abort_if(app(FederationPolicy::class)->websiteOnly($request), 403);
            abort_unless((int) $owner->credential_version === (int) $locked->credential_version, 409, __('Your account changed. Sign in again.'));
            $lockedProvider = IdentityProvider::query()->whereKey($provider->getKey())->lockForUpdate()->first();
            if (! $lockedProvider instanceof IdentityProvider || ! $lockedProvider->enabled || ! hash_equals($lockedProvider->issuer, $issuer)) {
                throw ValidationException::withMessages(['link' => __('This identity provider is no longer available.')]);
            }
            if (! self::validSubject($lockedProvider->type, $subject)) {
                throw ValidationException::withMessages(['link' => __('This is not a subject the provider can issue.')]);
            }
            if ($locked->isTestLogin()) {
                throw ValidationException::withMessages(['link' => __('Test logins cannot be linked to an upstream identity.')]);
            }
            if ($this->emergencyAccess->isDesignated($locked)) {
                throw ValidationException::withMessages(['link' => __('An emergency-access administrator stays local-only and cannot be linked.')]);
            }
            if (LinkedIdentity::query()->active()->where('user_id', $locked->getKey())->where('identity_provider_id', $lockedProvider->getKey())->exists()) {
                throw ValidationException::withMessages(['link' => __('Your account is already linked to an account at this provider.')]);
            }
            $claimed = LinkedIdentity::query()->where('issuer', $issuer)->where('upstream_subject', $subject)->lockForUpdate()->get()
                ->contains(static fn (LinkedIdentity $link): bool => $link->issuer === $issuer && $link->upstream_subject === $subject);
            if ($claimed) {
                throw ValidationException::withMessages(['link' => __('This account at the provider cannot be linked here. Ask an administrator.')]);
            }

            $link = new LinkedIdentity;
            $link->forceFill([
                'user_id' => $locked->getKey(),
                'former_user_id' => null,
                'identity_provider_id' => $lockedProvider->getKey(),
                'issuer' => $issuer,
                'upstream_subject' => $subject,
                'linked_by' => LinkedIdentity::LINKED_BY_SELF,
                'linked_at' => now(),
                // The upstream sign-in this link rests on is a completed sign-in through it.
                'last_authenticated_at' => $authenticatedAt,
                'window_renewed_at' => $authenticatedAt,
                'verification_source' => LinkedIdentity::VERIFIED_BY_UPSTREAM_SIGN_IN,
                'verified_email' => $verifiedEmail,
                'retired_at' => null,
                'retired_reason' => null,
            ]);
            try {
                $link->save();
            } catch (UniqueConstraintViolationException) {
                throw ValidationException::withMessages(['link' => __('This account at the provider is already linked.')]);
            }
            $this->audit->link($request, $locked, $locked, FederationAudit::EVENT_IDENTITY_LINKED, $link, [
                'rebound_retired_pair' => false,
            ]);

            return $link->load('provider');
        }, 3);
    }

    /**
     * An administrator's binding of an upstream identity to an account: the "approved administrative
     * binding" of the federation contract. Adds a sign-in method and removes none. A pair that was
     * linked before and retired is taken over only by this explicit binding.
     */
    public function bind(Request $request, User $actor, User $target, IdentityProvider $provider, string $subject): LinkedIdentity
    {
        return DB::transaction(function () use ($request, $actor, $target, $provider, $subject): LinkedIdentity {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request, recent: true);
            $locked = $this->administrators->target($users, $target);
            $lockedProvider = IdentityProvider::query()->whereKey($provider->getKey())->lockForUpdate()->firstOrFail();
            if (! self::validSubject($lockedProvider->type, $subject)) {
                throw ValidationException::withMessages(['upstream_subject' => __('This is not a subject the provider can issue.')]);
            }
            if ($locked->isTestLogin()) {
                throw ValidationException::withMessages(['user' => __('Test logins cannot be linked to an upstream identity.')]);
            }
            if ($this->emergencyAccess->isDesignated($locked)) {
                throw ValidationException::withMessages(['user' => __('An emergency-access administrator stays local-only and cannot be linked.')]);
            }
            if (LinkedIdentity::query()->active()->where('user_id', $locked->getKey())->where('identity_provider_id', $lockedProvider->getKey())->exists()) {
                throw ValidationException::withMessages(['user' => __('This account is already linked to an identity at this provider. Unlink it first.')]);
            }
            $existing = LinkedIdentity::query()->where('issuer', $lockedProvider->issuer)->where('upstream_subject', $subject)
                ->lockForUpdate()->get()
                ->first(static fn (LinkedIdentity $link): bool => $link->issuer === $lockedProvider->issuer && $link->upstream_subject === $subject);
            if ($existing instanceof LinkedIdentity && $existing->retired_at === null && $existing->user_id !== null) {
                throw ValidationException::withMessages(['upstream_subject' => __('This upstream identity is already linked to another account.')]);
            }

            $link = $existing ?? new LinkedIdentity;
            $link->forceFill([
                'user_id' => $locked->getKey(),
                'former_user_id' => null,
                'identity_provider_id' => $lockedProvider->getKey(),
                'issuer' => $lockedProvider->issuer,
                'upstream_subject' => $subject,
                'linked_by' => LinkedIdentity::LINKED_BY_ADMIN,
                'linked_at' => now(),
                'last_authenticated_at' => null,
                'window_renewed_at' => null,
                'outage_verified_at' => null,
                'verification_source' => LinkedIdentity::VERIFIED_BY_ADMINISTRATOR,
                'verified_email' => null,
                'retired_at' => null,
                'retired_reason' => null,
            ]);
            try {
                $link->save();
            } catch (UniqueConstraintViolationException) {
                throw ValidationException::withMessages(['upstream_subject' => __('This upstream identity or provider is already linked.')]);
            }
            $this->audit->link($request, $actor, $locked, FederationAudit::EVENT_IDENTITY_LINKED, $link, [
                'rebound_retired_pair' => $existing instanceof LinkedIdentity,
            ]);

            return $link->load('provider');
        }, 3);
    }

    /**
     * An administrator unlinks an identity. Like any removal of a sign-in method it advances the
     * account's credential generation and ends what that method may have established
     * ({@see ProviderAdministrators::invalidateAuthority()}). The account's subject is untouched.
     */
    public function unlink(Request $request, User $actor, User $target, LinkedIdentity $link): User
    {
        return DB::transaction(function () use ($request, $actor, $target, $link): User {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request, recent: true);
            $locked = $this->administrators->target($users, $target);
            $lockedLink = LinkedIdentity::query()->whereKey($link->getKey())->lockForUpdate()->first();
            abort_unless($lockedLink instanceof LinkedIdentity && $lockedLink->retired_at === null
                && $lockedLink->user_id === (int) $locked->getKey(), 404);
            if (app(FederationPolicy::class)->required($locked)?->identity_provider_id === $lockedLink->identity_provider_id) {
                throw ValidationException::withMessages(['link' => __('Change the required sign-in rule before removing its only identity.')]);
            }
            $this->retire($lockedLink, LinkedIdentity::RETIRED_UNLINKED);
            $this->administrators->invalidateAuthority($locked);
            $this->audit->link($request, $actor, $locked, FederationAudit::EVENT_IDENTITY_UNLINKED, $lockedLink, [
                'changed_fields' => ['linked_identities'],
            ]);

            // A restore immediately after this commit must be visible even before the next
            // identity status request. A transaction that rolls back must never move the mark.
            if (app(FederationLimits::class)->enabled()) {
                DB::afterCommit(static fn (): bool => app(RecoveryHighWater::class)->current());
            }

            return $locked;
        }, 3);
    }

    /** Retire every link of an account being deleted or merged into another. Call inside that transaction. */
    public function retireForAccount(User $locked, string $reason = LinkedIdentity::RETIRED_ACCOUNT_DELETED): int
    {
        if (DB::transactionLevel() < 1) {
            throw new LogicException('Retiring an account\'s links requires a locked directory transaction.');
        }
        $retired = 0;
        foreach (LinkedIdentity::query()->where('user_id', $locked->getKey())->whereNull('retired_at')->lockForUpdate()->get() as $link) {
            $this->retire($link, $reason);
            $retired++;
        }

        return $retired;
    }

    /**
     * Record a completed upstream sign-in through a link: the only writer of `last_authenticated_at`.
     * It also renews the refresh window, which is kept as a separate timestamp.
     */
    public function recordUpstreamSignIn(LinkedIdentity $link, CarbonInterface $at): void
    {
        if ($link->retired_at !== null || $link->user_id === null) {
            throw new LogicException('A retired link cannot record a sign-in.');
        }
        $link->forceFill(['last_authenticated_at' => $at, 'window_renewed_at' => $at])->save();
    }

    /**
     * The `linked_identities` list for each account, from two queries for any number of accounts.
     *
     * @param  list<int>  $userIds
     * @return array<int, list<array{id: int, provider: array{key: string, display_name: string, type: string}|null, issuer: string, upstream_subject: string, linked_by: string, linked_at: string|null, last_authenticated_at: string|null, verification_source: string}>>
     */
    public function payloads(array $userIds): array
    {
        $lists = array_fill_keys($userIds, []);
        if ($userIds === []) {
            return $lists;
        }
        $links = LinkedIdentity::query()->active()->with('provider')->whereIn('user_id', $userIds)->orderBy('id')->get();
        foreach ($links as $link) {
            $lists[(int) $link->user_id][] = self::payload($link);
        }

        return $lists;
    }

    /** @return array{id: int, provider: array{key: string, display_name: string, type: string}|null, issuer: string, upstream_subject: string, linked_by: string, linked_at: string|null, last_authenticated_at: string|null, verification_source: string} */
    public static function payload(LinkedIdentity $link): array
    {
        $provider = $link->provider;

        return [
            'id' => (int) $link->getKey(),
            'provider' => $provider instanceof IdentityProvider ? [
                'key' => $provider->key,
                'display_name' => $provider->display_name,
                'type' => $provider->type,
            ] : null,
            'issuer' => $link->issuer,
            'upstream_subject' => $link->upstream_subject,
            'linked_by' => $link->linked_by,
            'linked_at' => $link->linked_at?->toISOString(),
            'last_authenticated_at' => $link->last_authenticated_at?->toISOString(),
            'verification_source' => $link->verification_source,
        ];
    }

    private function requireCurrentDirectory(): void
    {
        if (app(FederationLimits::class)->enabled()) {
            abort_unless(app(RecoveryHighWater::class)->current(), 503, __('Directory recovery is required.'), ['Retry-After' => '60']);
        }
    }

    private function retire(LinkedIdentity $link, string $reason): void
    {
        $link->forceFill([
            'former_user_id' => $link->user_id ?? $link->former_user_id,
            'user_id' => null,
            'retired_at' => now(),
            'retired_reason' => $reason,
        ])->save();
    }
}
