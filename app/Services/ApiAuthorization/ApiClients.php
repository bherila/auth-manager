<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\ApiConsent;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\ApiPersonalToken;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\DirectoryAdminAuditLogger;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Contracts\Pagination\LengthAwarePaginator;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;

/**
 * What provider administrators see and revoke of the clients and tokens that use the instance's
 * APIs (docs/api-authorization.md, section 4, "Administration").
 *
 * Every revocation needs a recent sign-in and locks people, then registrations, then grants, the
 * order AgentCredentials::exchange() takes them in: a refresh in progress finishes first and its
 * grant is then deleted, or it finds nothing to refresh.
 */
final readonly class ApiClients
{
    /** Everything under one fingerprint, for everyone. */
    public const CLIENTS_REVOKED_EVENT = 'api_clients_revoked';

    /** Every connection and personal token one person has. */
    public const PERSON_REVOKED_EVENT = 'api_access_revoked';

    /** The most connections one person's page lists; revoking everything has no limit. */
    public const LISTED = 200;

    private const PER_PAGE = 25;

    public function __construct(
        private ApiConsents $consents,
        private PersonalTokens $tokens,
        private ProviderAdministrators $administrators,
        private DirectoryAdminAuditLogger $audit,
        private RecoveryHighWater $recovery,
    ) {}

    /**
     * Fingerprint registrations an earlier release made. Returns whether any are left.
     */
    public function fingerprintOlder(int $limit = 1000): bool
    {
        do {
            $rows = DB::table('api_agents')->whereNull('fingerprint')->orderBy('id')->limit(min($limit, 500))
                ->get(['id', 'software_id', 'name', 'redirect_uris']);
            $groups = $rows->groupBy(static fn (object $row): string => ClientFingerprint::of($row->software_id, $row->name, self::redirects($row)));
            foreach ($groups as $fingerprint => $same) {
                DB::table('api_agents')->whereIn('id', $same->pluck('id'))->whereNull('fingerprint')->update(['fingerprint' => (string) $fingerprint]);
            }
            $limit -= $rows->count();
        } while ($limit > 0 && $rows->isNotEmpty());

        return $rows->isNotEmpty() && DB::table('api_agents')->whereNull('fingerprint')->exists();
    }

    /** One row per fingerprint, the clients with most registrations in use first. */
    public function groups(): LengthAwarePaginator
    {
        $page = $this->aggregate()->orderByDesc('bound')->orderByDesc('recent')->orderBy('fingerprint')->paginate(self::PER_PAGE);
        $live = $this->livePeople(array_column($page->items(), 'fingerprint'));

        return $page->through(fn (object $row): array => $this->group($row, $live));
    }

    /** @return array<string, mixed>|null */
    public function find(string $fingerprint): ?array
    {
        $row = $this->aggregate()->where('fingerprint', $fingerprint)->first();
        if (! $row) {
            return null;
        }
        $latest = DB::table('api_agents')->where('fingerprint', $fingerprint)->latest()->orderBy('id')->first(['software_id', 'redirect_uris']);

        return [...$this->group($row, $this->livePeople([$fingerprint])),
            'software_id' => $latest?->software_id,
            'redirects' => $latest ? array_values(array_unique(array_map(ClientFingerprint::withoutLoopbackPort(...), self::redirects($latest)))) : [],
        ];
    }

    /** The people who own a registration under this fingerprint. */
    public function people(string $fingerprint): LengthAwarePaginator
    {
        $owned = DB::table('api_agents')->where('fingerprint', $fingerprint)->whereNotNull('user_id')
            ->groupBy('user_id')->select('user_id')->selectRaw('count(*) as registrations');

        return User::query()->joinSub($owned, 'owned', 'owned.user_id', '=', 'users.id')
            ->orderBy('users.name')->orderBy('users.id')
            ->paginate(self::PER_PAGE, ['users.id', 'users.name', 'users.email', 'owned.registrations']);
    }

    /**
     * A person's connections, newest first: their consents, then grants from before consent records.
     *
     * @return Collection<int, array{id: string, client: string, fingerprint: string|null, api: string, scopes: list<string>, since: mixed, used: mixed}>
     */
    public function connections(User $user): Collection
    {
        $consents = ApiConsent::where('api_consents.user_id', $user->id)->whereNull('revoked_at')
            ->join('api_agents as clients', 'clients.id', '=', 'api_consents.client_id')
            ->orderByDesc('last_granted_at')->orderBy('api_consents.id')->limit(self::LISTED)
            ->get(['api_consents.id', 'clients.name', 'clients.fingerprint', 'api', 'scopes', 'first_granted_at', 'last_used_at'])
            ->toBase()->map(fn (ApiConsent $consent): array => $this->connection($consent, $consent->scopes, $consent->first_granted_at, $consent->last_used_at));
        $older = ApiGrant::where('api_grants.user_id', $user->id)->whereNull('scopes')->where('expires_at', '>', now())
            ->join('api_agents as clients', 'clients.id', '=', 'api_grants.client_id')
            ->whereNotExists(fn (Builder $query) => $query->from('api_consents')->whereColumn('api_consents.client_id', 'api_grants.client_id')
                ->whereColumn('api_consents.user_id', 'api_grants.user_id')->whereColumn('api_consents.api', 'api_grants.api'))
            ->orderByDesc('api_grants.created_at')->orderBy('api_grants.id')->limit(self::LISTED)
            ->get(['api_grants.id', 'clients.name', 'clients.fingerprint', 'api', 'scopes', 'api_grants.created_at'])
            ->toBase()->map(fn (ApiGrant $grant): array => $this->connection($grant, $grant->grantedScopes(), $grant->created_at, null));

        return $consents->concat($older)->take(self::LISTED);
    }

    /** @return Collection<int, ApiPersonalToken> */
    public function personalTokens(User $user): Collection
    {
        return ApiPersonalToken::where('user_id', $user->id)->where('expires_at', '>', now())->latest()->orderBy('id')
            ->get(['id', 'name', 'api', 'scopes', 'expires_at', 'last_used_at', 'created_at'])->toBase();
    }

    /**
     * Delete every registration under this fingerprint, with the consents and grants made for it.
     * One audit record names the fingerprint and the counts.
     *
     * @return array{registrations: int, connections: int, grants: int, people: int}
     */
    public function revokeFingerprint(Request $request, User $actor, string $fingerprint): array
    {
        // Registrations an earlier release made may belong to it too.
        $this->fingerprintOlder(PHP_INT_MAX);

        return DB::transaction(function () use ($request, $actor, $fingerprint): array {
            [$administrator] = $this->lock($request, $actor);
            // Holding the registrations is enough for the grants: exchange() locks the registration
            // first, and a new grant or consent needs it to exist.
            $clients = DB::table('api_agents')->where('fingerprint', $fingerprint)->orderBy('id')->lockForUpdate()->get(['name', 'user_id']);
            $ids = DB::table('api_agents')->where('fingerprint', $fingerprint)->select('id');
            $revoked = [
                'registrations' => $clients->count(),
                // One per person, client and API, also when only a grant from before consent records shows it.
                'connections' => DB::query()->fromSub(
                    DB::table('api_consents')->whereIn('client_id', $ids)->whereNull('revoked_at')->select('user_id', 'client_id', 'api')
                        ->union(DB::table('api_grants')->whereIn('client_id', $ids)->whereNull('scopes')->where('expires_at', '>', now())
                            ->select('user_id', 'client_id', 'api')), 'connected')->count(),
                'grants' => ApiGrant::whereIn('client_id', $ids)->where('expires_at', '>', now())->count(),
                'people' => $clients->pluck('user_id')->filter()->unique()->count(),
            ];
            if ($clients->isEmpty()) {
                return $revoked;
            }
            // The foreign keys delete the consents, grants and refresh records.
            DB::table('api_agents')->where('fingerprint', $fingerprint)->delete();
            AuthAuditLog::create([
                'user_id' => null, 'acting_user_id' => $administrator->getKey(), 'email' => null,
                'event' => self::CLIENTS_REVOKED_EVENT, 'auth_method' => 'admin', 'succeeded' => true,
                'ip_address' => ClientIp::resolve($request), 'user_agent' => $request->userAgent(),
                'session_id' => $request->hasSession() ? $request->session()->getId() : null,
                'metadata' => ['fingerprint' => $fingerprint, 'client_name' => $clients->first()->name, ...$revoked],
            ]);

            return $revoked;
        }, 3);
    }

    /** Revoke one connection, by its consent or, from before consent records, its grant. */
    public function revokeConnection(Request $request, User $actor, User $target, string $id): bool
    {
        return DB::transaction(function () use ($request, $actor, $target, $id): bool {
            [$administrator, $person] = $this->lock($request, $actor, $target);
            $subject = ApiConsent::whereKey($id)->where('user_id', $person->id)->first(['client_id', 'api'])
                ?? ApiGrant::whereKey($id)->where('user_id', $person->id)->first(['client_id', 'api']);
            if (! $subject || ! $this->consents->revoke($person, $subject->client_id, $subject->api, $request, $administrator)) {
                return false;
            }
            $this->consents->removeUnused($person, $subject->client_id);

            return true;
        }, 3);
    }

    public function revokeToken(Request $request, User $actor, User $target, string $id): bool
    {
        return DB::transaction(function () use ($request, $actor, $target, $id): bool {
            [$administrator, $person] = $this->lock($request, $actor, $target);

            return $this->tokens->revoke($person, $id, $request, $administrator);
        }, 3);
    }

    /**
     * Revoke every connection and personal token this person has. Each is audited on its own, and
     * the counts once.
     *
     * @return array{connections: int, personal: int, registrations: int}
     */
    public function revokePerson(Request $request, User $actor, User $target): array
    {
        return DB::transaction(function () use ($request, $actor, $target): array {
            [$administrator, $person] = $this->lock($request, $actor, $target);
            $connections = DB::table('api_consents')->where('user_id', $person->id)->whereNull('revoked_at')->select('client_id', 'api')
                ->union(DB::table('api_grants')->where('user_id', $person->id)->select('client_id', 'api'))->get()
                ->sortBy(['client_id', 'api'])
                ->filter(fn (object $row): bool => $this->consents->revoke($person, $row->client_id, $row->api, $request, $administrator));
            // Not named "tokens": the off-box copy redacts any key that names one.
            $revoked = [
                'connections' => $connections->count(),
                'personal' => $this->personalTokens($person)
                    ->filter(fn (ApiPersonalToken $token): bool => $this->tokens->revoke($person, $token->id, $request, $administrator))->count(),
                'registrations' => $this->consents->removeUnused($person),
            ];
            if (array_sum($revoked) > 0) {
                $this->audit->record($request, $administrator, $person, self::PERSON_REVOKED_EVENT, $revoked);
            }

            return $revoked;
        }, 3);
    }

    /**
     * Lock the administrator and the person together, in id order, and check the administrator's
     * authority and recent sign-in.
     *
     * @return array{0: User, 1: User}
     */
    private function lock(Request $request, User $actor, ?User $target = null): array
    {
        $target ??= $actor;
        $users = User::withTrashed()->whereKey([$actor->getKey(), $target->getKey()])->orderBy('id')->lockForUpdate()->get();

        return [$this->administrators->actor($users, $actor, $request, recent: true), $this->administrators->target($users, $target)];
    }

    private function aggregate(): Builder
    {
        return DB::table('api_agents')->whereNotNull('fingerprint')->groupBy('fingerprint')->select('fingerprint')
            ->selectRaw('min(name) as name, count(distinct name) as names, count(user_id) as bound, count(*) - count(user_id) as unbound')
            ->selectRaw('sum(case when created_at >= ? then 1 else 0 end) as recent', [now()->subDay()]);
    }

    /**
     * How many people hold a connection that can still renew, by fingerprint.
     *
     * @param  list<string>  $fingerprints
     * @return Collection<string, int>
     */
    private function livePeople(array $fingerprints): Collection
    {
        $people = DB::table('api_grants')->join('api_agents as clients', 'clients.id', '=', 'api_grants.client_id')
            ->whereIn('fingerprint', $fingerprints)->whereNotNull('refresh_hash')->where('expires_at', '>', now())
            // A restore ends every earlier grant at its next renewal.
            ->where('recovery_epoch', $this->recovery->epoch())
            ->distinct()->select('fingerprint', 'api_grants.user_id');

        return DB::query()->fromSub($people, 'live')->groupBy('fingerprint')->select('fingerprint')
            ->selectRaw('count(*) as people')->pluck('people', 'fingerprint');
    }

    /**
     * @param  Collection<string, int>  $live
     * @return array<string, mixed>
     */
    private function group(object $row, Collection $live): array
    {
        return [
            'fingerprint' => $row->fingerprint, 'name' => $row->name, 'other_names' => (int) $row->names - 1,
            'bound' => (int) $row->bound, 'unbound' => (int) $row->unbound, 'recent' => (int) $row->recent,
            'people' => (int) ($live[$row->fingerprint] ?? 0), 'denied' => ClientFingerprint::denied($row->fingerprint),
        ];
    }

    /**
     * @param  list<string>  $scopes
     * @return array{id: string, client: string, fingerprint: string|null, api: string, scopes: list<string>, since: mixed, used: mixed}
     */
    private function connection(ApiConsent|ApiGrant $row, array $scopes, mixed $since, mixed $used): array
    {
        return ['id' => $row->id, 'client' => $row->getAttribute('name'), 'fingerprint' => $row->getAttribute('fingerprint'),
            'api' => $row->api, 'scopes' => $scopes, 'since' => $since, 'used' => $used];
    }

    /** @return list<string> */
    private static function redirects(object $row): array
    {
        return array_values(array_filter((array) json_decode($row->redirect_uris, true), is_string(...)));
    }
}
