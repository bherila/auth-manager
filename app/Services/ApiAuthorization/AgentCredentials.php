<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\ApiConsent;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\MinimumSignIn;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use LogicException;
use Throwable;

final readonly class AgentCredentials
{
    /** The most registrations one person may own. */
    public const REGISTRATION_LIMIT = 25;

    /** A registration nobody uses any more was removed. */
    public const PRUNED_EVENT = 'dynamic_client_pruned';

    public const REUSE_EVENT = 'api_grant_reuse_revoked';

    /** The API's application no longer allows the person: the lineage ended. */
    public const ELIGIBILITY_EVENT = 'api_eligibility_revoked';

    public function __construct(
        private AgentAccess $access,
        private ApiSigningKeys $keys,
        private RecoveryHighWater $recovery,
        private ApiConsents $consents,
        private ApplicationEligibility $eligibility,
        private MinimumSignIn $minimum,
    ) {}

    /**
     * Start a grant for the scopes this decision allows.
     *
     * @param  array<string, mixed>  $pending
     */
    public function authorize(User $user, array $pending, EligibilityDecision $decision): string
    {
        if ($decision->scopes === [] || ! $decision->concerns($user, $pending)) {
            throw new LogicException('A grant needs a decision that allows it.');
        }
        // Checked before the consent screen; raised since, or reached another way, it still holds.
        $application = $this->minimum->forApi(config('auth-manager.api_catalog.apis')[$pending['api']] ?? []);
        abort_unless(MinimumSignIn::reached($application?->minimum_sign_in, $pending['authentication']['acr'] ?? null), 403, __('The application needs a stronger sign-in.'));
        $code = Str::random(64);
        $input = $pending['input'];
        $grant = new ApiGrant;
        $grant->forceFill([
            'user_id' => $user->id, 'client_id' => $input['client_id'],
            'api' => $pending['api'], 'resource' => $pending['resource'], 'policy_hash' => $pending['policy_hash'],
            'scopes' => $decision->scopes,
            'credential_version' => (int) $user->credential_version, 'recovery_epoch' => $this->recovery->epoch(),
            'authentication' => $pending['authentication'],
            'redirect_uri' => $input['redirect_uri'], 'challenge' => $input['code_challenge'],
            'code_hash' => hash('sha256', $code), 'expires_at' => now()->addMinutes(5),
        ])->save();

        return $code;
    }

    /**
     * Tokens, `invalid_scope` for a request naming other scopes than the grant's, or null.
     *
     * A refresh the application decides asks it first: the transaction below holds row locks and
     * may be retried, so it only applies the answer, after repeating every check under lock.
     */
    public function exchange(Request $request, array $input, ?array $scopes): array|string|null
    {
        $refresh = $input['grant_type'] === 'refresh_token';
        $digest = hash('sha256', $refresh ? $input['refresh_token'] : $input['code']);
        $id = $refresh
            ? DB::table('api_refreshes')->where('digest', $digest)->value('grant_id')
            : ApiGrant::where('code_hash', $digest)->value('id');
        $candidate = $id ? ApiGrant::find($id) : null;
        if (! $candidate || $candidate->client_id !== $input['client_id']) {
            return null;
        }
        $decision = $refresh && ApplicationEligibility::decides(self::api($candidate))
            ? $this->askBeforeRefresh($request, $input, $digest, $scopes, $candidate) : null;

        return DB::transaction(function () use ($request, $candidate, $input, $refresh, $digest, $scopes, $decision): array|string|null {
            // Serialize new registrations by owner, then lock the registration and its lineage.
            $user = User::whereKey($candidate->user_id)->lockForUpdate()->first();
            $client = DB::table('api_agents')->where('id', $candidate->client_id)->lockForUpdate()->first();
            $grant = ApiGrant::whereKey($candidate->id)->lockForUpdate()->first();
            [$state, $target, $unrecorded] = $this->assess($request, $input, $digest, $scopes, $user, $client, $grant);
            if (in_array($state, ['reused', 'ended', 'weak'], true)) {
                // Return normally so the deletion commits.
                $grant->delete();
                if ($state === 'reused') {
                    $this->audit($request, $user, $grant, self::REUSE_EVENT, $refresh ? 'refresh_token' : 'authorization_code');
                } elseif ($state === 'weak') {
                    $this->minimum->auditStopped($request, $user, $grant->client_id, $target['definition']['application'], $grant->api);
                }

                return null;
            }
            if ($state !== 'valid') {
                return $state === 'invalid_scope' ? $state : null;
            }

            if ($refresh && ApplicationEligibility::decides($target['definition'])) {
                // No usable answer refuses nobody, and an answer to another question is not one: the
                // grant may have become valid, or changed, since the application was asked.
                abort_unless($decision?->answered && $decision->concerns($user, $target) && $decision->asked === $grant->grantedScopes(),
                    503, '', ['Retry-After' => '60']);
                if ($decision->refused()) {
                    $grant->delete();
                    $this->audit($request, $user, $grant, self::ELIGIBILITY_EVENT, $decision->reason);

                    return null;
                }
                // Recorded on the lineage, so a later allowance cannot widen it again.
                if ($decision->withheld()) {
                    $grant->scopes = $decision->scopes;
                }
            }

            if ($client->user_id === null) {
                if (DB::table('api_agents')->where('user_id', $user->id)->count() >= self::REGISTRATION_LIMIT) {
                    return null;
                }
                ApiGrant::where('client_id', $client->id)->where('user_id', '!=', $user->id)->delete();
                // Consent is recorded at approval, before the exchange; only the owner's survives binding.
                ApiConsent::where('client_id', $client->id)->where('user_id', '!=', $user->id)->delete();
            }
            if ($unrecorded) {
                $this->consents->record($user, $client->id, $grant->api, $target['definition'], $grant->grantedScopes(), $grant->redirect_uri);
            }
            $this->consents->used($grant);
            DB::table('api_agents')->where('id', $client->id)->update(['user_id' => $user->id, 'updated_at' => now()]);

            $grant->policy_hash = $target['policy_hash'];
            // From here on introspection checks the consent of a grant made before consent records.
            $grant->scopes ??= $grant->grantedScopes();

            return $this->issue($grant, $user->providerSubject(), $target['definition']['lifetimes']);
        }, 3);
    }

    /** The application is asked only about a refresh that would otherwise succeed: never for a replay. */
    private function askBeforeRefresh(Request $request, array $input, string $digest, ?array $scopes, ApiGrant $grant): ?EligibilityDecision
    {
        $user = User::find($grant->user_id);
        $client = DB::table('api_agents')->where('id', $grant->client_id)->first();
        [$state, $target] = $this->assess($request, $input, $digest, $scopes, $user, $client, $grant);

        return $state === 'valid' ? $this->eligibility->forRefresh($user, $target, $grant->grantedScopes()) : null;
    }

    /**
     * What this request may do with this grant, by the provider's own records. Changes nothing.
     *
     * @return array{0: 'refused'|'invalid_scope'|'reused'|'ended'|'weak'|'valid', 1: array<string, mixed>|null, 2: bool}
     */
    private function assess(Request $request, array $input, string $digest, ?array $scopes, ?User $user, ?object $client, ?ApiGrant $grant): array
    {
        $refresh = $input['grant_type'] === 'refresh_token';
        if (! $user || ! $client || ! $grant || $grant->expires_at->isPast()
            || ($client->user_id !== null && (string) $client->user_id !== (string) $user->id)) {
            return ['refused', null, false];
        }

        if (! $refresh) {
            $challenge = rtrim(strtr(base64_encode(hash('sha256', $input['code_verifier'], true)), '+/', '-_'), '=');
            if ($grant->created_at->copy()->addMinutes(5)->isPast() || $grant->redirect_uri !== $input['redirect_uri']
                || ! hash_equals($grant->challenge, $challenge)) {
                return ['refused', null, false];
            }
        }

        if ($request->has('resource') && OAuthResourceIndicator::canonicalize($request->input('resource')) !== $grant->resource) {
            return ['refused', null, false];
        }
        // A spent code or refresh token, presented again.
        $spent = $refresh ? $grant->refresh_hash !== $digest : $grant->access_hash !== null;
        // A grant is one lineage: the code, and every refresh token rotated from it. Reuse
        // revokes the whole lineage (RFC 9700, 4.14), also while its API is off. Naming other
        // scopes must not hide a replay: a narrowing changes the lineage's own.
        if ($spent) {
            return ['reused', null, false];
        }
        if ($scopes !== null && $scopes !== $grant->grantedScopes()) {
            return ['invalid_scope', null, false];
        }
        $target = $this->access->target($request, $grant->resource);
        abort_unless($target, 503, '', ['Retry-After' => '60']);

        // A grant made before consent records was approved on a screen showing only the
        // connection scope. Its unchanged policy hash means unchanged text; it is recorded later.
        $unrecorded = $grant->scopes === null
            && ! ApiConsent::where('user_id', $user->id)->where('client_id', $client->id)->where('api', $grant->api)->exists();

        if (! AgentAccess::policyHolds($grant->policy_hash, $grant->api, $target['definition'], $grant->resource)
            // The API's absolute limit may have been shortened since the last renewal.
            || $grant->created_at->copy()->addSeconds($target['definition']['lifetimes']['absolute'])->isPast()
            || $grant->credential_version !== (int) $user->credential_version
            || $grant->recovery_epoch !== $this->recovery->epoch()
            || array_diff($grant->grantedScopes(), $target['scopes'])
            || ! ($unrecorded || $this->consents->covers($user, $client->id, $grant->api, $target['definition'], $grant->grantedScopes()))) {
            return ['ended', $target, $unrecorded];
        }

        // A code needs the application's level as it is now; a refresh only what was set for
        // connections that already existed. Either way the grant keeps the sign-in it came from.
        $application = $this->minimum->forApi($target['definition']);
        if (! MinimumSignIn::reached($refresh ? $application?->minimum_sign_in_on_refresh : $application?->minimum_sign_in, $grant->authentication['acr'] ?? null)) {
            return ['weak', $target, $unrecorded];
        }

        // Refused without consuming the token: a suspended account, an expired federation
        // window, a paused application or withdrawn access can come back, and the same
        // refresh token then works again until the lineage's idle or absolute limit.
        return [$this->access->eligible($user, $target) ? 'valid' : 'refused', $target, $unrecorded];
    }

    /** @return array<string, mixed> the grant's API as the catalog has it now, or nothing */
    private static function api(ApiGrant $grant): array
    {
        return config('auth-manager.api_catalog.apis')[$grant->api] ?? [];
    }

    private function audit(Request $request, User $user, ApiGrant $grant, string $event, ?string $reason): void
    {
        AuthAuditLog::create([
            'user_id' => $user->getKey(), 'email' => $user->email,
            'event' => $event, 'succeeded' => false, 'reason' => $reason,
            'ip_address' => ClientIp::resolve($request), 'user_agent' => $request->userAgent(),
            'metadata' => ['client_id' => $grant->client_id, 'api' => $grant->api],
        ]);
    }

    private function issue(ApiGrant $grant, string $subject, array $limits): array
    {
        $now = now();
        $end = $grant->created_at->copy()->addSeconds($limits['absolute']);
        $ttl = min($limits['access'], $end->timestamp - $now->timestamp);
        abort_if($ttl < 1, 400);
        $scope = implode(' ', $grant->grantedScopes());
        try {
            $access = $this->keys->sign([
                'iss' => config('auth-manager.issuer'), 'aud' => $grant->resource,
                'sub' => $subject, 'client_id' => $grant->client_id,
                'jti' => (string) Str::uuid(), 'grant_id' => $grant->id,
                'iat' => $now->timestamp, 'nbf' => $now->timestamp, 'exp' => $now->timestamp + $ttl,
                'scope' => $scope, 'credential_version' => $grant->credential_version,
                'recovery_epoch' => $grant->recovery_epoch, ...$grant->authentication,
            ]);
        } catch (Throwable) {
            abort(503, '', ['Retry-After' => '60']);
        }
        $renew = 'api_renew_'.Str::random(64);
        $grant->access_hash = hash('sha256', $access);
        $grant->refresh_hash = hash('sha256', $renew);
        $grant->expires_at = $end->min($now->copy()->addSeconds($limits['idle']));
        $grant->save();
        DB::table('api_refreshes')->insert(['digest' => $grant->refresh_hash, 'grant_id' => $grant->id]);

        return [
            'token_type' => 'Bearer', 'scope' => $scope, 'expires_in' => $ttl,
            'access_token' => $access, 'refresh_token' => $renew,
        ];
    }

    public static function prune(): void
    {
        ApiGrant::where('expires_at', '<=', now())->delete();
        DB::table('api_agents')->whereNull('user_id')->where('created_at', '<', now()->subDay())->delete();
        self::pruneIdle();
        ApiConsents::prune();
    }

    /** Owned registrations with no grant for 30 days, removed and audited in batches. */
    private static function pruneIdle(): void
    {
        $before = now()->subDays(30);
        $idle = static fn (): Builder => DB::table('api_agents')->whereNotNull('user_id')->where('updated_at', '<', $before)
            ->whereNotIn('id', ApiGrant::select('client_id'));

        $idle()->select('id')->chunkById(500, static function (Collection $found) use ($idle): void {
            DB::transaction(static function () use ($idle, $found): void {
                $ids = $found->pluck('id');
                $locked = DB::table('api_agents')->whereIn('id', $ids)->lockForUpdate()->pluck('user_id', 'id');
                // One may have gained a grant since it was found, so the deletion decides again.
                $idle()->whereIn('id', $ids)->delete();
                $kept = DB::table('api_agents')->whereIn('id', $ids)->pluck('id', 'id');
                $now = now();
                AuthAuditLog::insert($locked->diffKeys($kept)->map(static fn (mixed $user, string $id): array => [
                    'user_id' => $user, 'event' => self::PRUNED_EVENT, 'succeeded' => true, 'reason' => 'idle',
                    'metadata' => json_encode(['client_id' => $id], JSON_THROW_ON_ERROR),
                    'created_at' => $now, 'updated_at' => $now,
                ])->values()->all());
            }, 3);
        });
    }
}
