<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Support\ProviderSubjects;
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
 * Release 1 creates links only by an administrator's binding. Interactive linking by the account
 * owner needs the upstream sign-in flow, which is not built yet; nothing links automatically.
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
        if ($type === IdentityProvider::TYPE_AUTH_MANAGER) {
            // Another Auth Manager instance issues subjects as this one does (docs/identity-subjects.md).
            return ProviderSubjects::valid($subject);
        }

        // Printable ASCII, bounded: refused when longer, never truncated.
        return preg_match('/\A[\x21-\x7E]{1,'.LinkedIdentity::MAX_SUBJECT_BYTES.'}\z/', $subject) === 1;
    }

    /** The account an issuer + subject pair is linked to, compared byte for byte, or null. */
    public function resolve(string $issuer, string $subject): ?User
    {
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
                throw ValidationException::withMessages(['upstream_subject' => 'This is not a subject the provider can issue.']);
            }
            if ($locked->isTestLogin()) {
                throw ValidationException::withMessages(['user' => 'Test logins cannot be linked to an upstream identity.']);
            }
            if ($this->emergencyAccess->isDesignated($locked)) {
                throw ValidationException::withMessages(['user' => 'An emergency-access administrator stays local-only and cannot be linked.']);
            }
            if (LinkedIdentity::query()->active()->where('user_id', $locked->getKey())->where('identity_provider_id', $lockedProvider->getKey())->exists()) {
                throw ValidationException::withMessages(['user' => 'This account is already linked to an identity at this provider. Unlink it first.']);
            }
            $existing = LinkedIdentity::query()->where('issuer', $lockedProvider->issuer)->where('upstream_subject', $subject)
                ->lockForUpdate()->get()
                ->first(static fn (LinkedIdentity $link): bool => $link->issuer === $lockedProvider->issuer && $link->upstream_subject === $subject);
            if ($existing instanceof LinkedIdentity && $existing->retired_at === null && $existing->user_id !== null) {
                throw ValidationException::withMessages(['upstream_subject' => 'This upstream identity is already linked to another account.']);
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
                'verification_source' => LinkedIdentity::VERIFIED_BY_ADMINISTRATOR,
                'verified_email' => null,
                'retired_at' => null,
                'retired_reason' => null,
            ]);
            try {
                $link->save();
            } catch (UniqueConstraintViolationException) {
                throw ValidationException::withMessages(['upstream_subject' => 'This upstream identity or provider is already linked.']);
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
            $this->retire($lockedLink, LinkedIdentity::RETIRED_UNLINKED);
            $this->administrators->invalidateAuthority($locked);
            $this->audit->link($request, $actor, $locked, FederationAudit::EVENT_IDENTITY_UNLINKED, $lockedLink, [
                'changed_fields' => ['linked_identities'],
            ]);

            return $locked;
        }, 3);
    }

    /** Retire every link of an account being deleted. Call inside the retirement transaction. */
    public function retireForAccount(User $locked): int
    {
        if (DB::transactionLevel() < 1) {
            throw new LogicException('Retiring an account\'s links requires a locked directory transaction.');
        }
        $retired = 0;
        foreach (LinkedIdentity::query()->where('user_id', $locked->getKey())->whereNull('retired_at')->lockForUpdate()->get() as $link) {
            $this->retire($link, LinkedIdentity::RETIRED_ACCOUNT_DELETED);
            $retired++;
        }

        return $retired;
    }

    /**
     * Record a completed upstream sign-in through a link: the only writer of `last_authenticated_at`.
     * It also renews the refresh window, which is kept as a separate timestamp. For the upstream
     * sign-in flow, which is not built yet.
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
