<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\ApiConsent;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Throwable;

final readonly class AgentCredentials
{
    public const REUSE_EVENT = 'api_grant_reuse_revoked';

    public function __construct(
        private AgentAccess $access,
        private ApiSigningKeys $keys,
        private RecoveryHighWater $recovery,
        private ApiConsents $consents,
    ) {}

    public function authorize(User $user, array $pending): string
    {
        $code = Str::random(64);
        $input = $pending['input'];
        $grant = new ApiGrant;
        $grant->forceFill([
            'user_id' => $user->id, 'client_id' => $input['client_id'],
            'api' => $pending['api'], 'resource' => $pending['resource'], 'policy_hash' => $pending['policy_hash'],
            'scopes' => $pending['scopes'],
            'credential_version' => (int) $user->credential_version, 'recovery_epoch' => $this->recovery->epoch(),
            'authentication' => $pending['authentication'],
            'redirect_uri' => $input['redirect_uri'], 'challenge' => $input['code_challenge'],
            'code_hash' => hash('sha256', $code), 'expires_at' => now()->addMinutes(5),
        ])->save();

        return $code;
    }

    /** Tokens, `invalid_scope` for a request naming other scopes than the grant's, or null. */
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

        return DB::transaction(function () use ($request, $candidate, $input, $refresh, $digest, $scopes): array|string|null {
            // Serialize new registrations by owner, then lock the registration and its lineage.
            $user = User::whereKey($candidate->user_id)->lockForUpdate()->first();
            $client = DB::table('api_agents')->where('id', $candidate->client_id)->lockForUpdate()->first();
            $grant = ApiGrant::whereKey($candidate->id)->lockForUpdate()->first();
            if (! $user || ! $client || ! $grant || $grant->expires_at->isPast()
                || ($client->user_id !== null && (string) $client->user_id !== (string) $user->id)) {
                return null;
            }

            if (! $refresh) {
                $challenge = rtrim(strtr(base64_encode(hash('sha256', $input['code_verifier'], true)), '+/', '-_'), '=');
                if ($grant->created_at->copy()->addMinutes(5)->isPast() || $grant->redirect_uri !== $input['redirect_uri']
                    || ! hash_equals($grant->challenge, $challenge)) {
                    return null;
                }
            }

            if ($request->has('resource') && OAuthResourceIndicator::canonicalize($request->input('resource')) !== $grant->resource) {
                return null;
            }
            if ($scopes !== null && $scopes !== $grant->grantedScopes()) {
                return 'invalid_scope';
            }
            $target = $this->access->target($request, $grant->resource);
            abort_unless($target, 503, '', ['Retry-After' => '60']);

            // A grant made before consent records was approved on a screen showing only the
            // connection scope. Its unchanged policy hash means unchanged text; it is recorded below.
            $unrecorded = $grant->scopes === null
                && ! ApiConsent::where('user_id', $user->id)->where('client_id', $client->id)->where('api', $grant->api)->exists();

            // A grant is one lineage: the code, and every refresh token rotated from it. A spent
            // code or refresh token presented again revokes the whole lineage (RFC 9700, 4.14).
            // Return normally so the deletion commits.
            $reused = $refresh ? $grant->refresh_hash !== $digest : $grant->access_hash !== null;
            if ($reused || ! hash_equals($grant->policy_hash, $target['policy_hash'])
                || $grant->credential_version !== (int) $user->credential_version
                || $grant->recovery_epoch !== $this->recovery->epoch()
                || array_diff($grant->grantedScopes(), $target['scopes'])
                || ! ($unrecorded || $this->consents->covers($user, $client->id, $grant->api, $target['definition'], $grant->grantedScopes()))) {
                $grant->delete();
                if ($reused) {
                    $this->reused($request, $user, $grant, $refresh);
                }

                return null;
            }
            // Refused without consuming the token: a suspended account, an expired federation
            // window, a paused application or withdrawn access can come back, and the same
            // refresh token then works again until the lineage's idle or absolute limit.
            if (! $this->access->eligible($user, $target)) {
                return null;
            }

            if ($client->user_id === null) {
                if (DB::table('api_agents')->where('user_id', $user->id)->count() >= 25) {
                    return null;
                }
                ApiGrant::where('client_id', $client->id)->where('user_id', '!=', $user->id)->delete();
                // Consent is recorded at approval, before the exchange; only the owner's survives binding.
                ApiConsent::where('client_id', $client->id)->where('user_id', '!=', $user->id)->delete();
            }
            if ($unrecorded) {
                $this->consents->record($user, $client->id, $grant->api, $target['definition'], $grant->grantedScopes());
            }
            $this->consents->used($grant);
            DB::table('api_agents')->where('id', $client->id)->update(['user_id' => $user->id, 'updated_at' => now()]);

            return $this->issue($grant, $user->providerSubject(), $target['definition']['lifetimes']);
        }, 3);
    }

    private function reused(Request $request, User $user, ApiGrant $grant, bool $refresh): void
    {
        AuthAuditLog::create([
            'user_id' => $user->getKey(), 'email' => $user->email,
            'event' => self::REUSE_EVENT, 'succeeded' => false, 'reason' => $refresh ? 'refresh_token' : 'authorization_code',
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
        DB::table('api_agents')->whereNotNull('user_id')->where('updated_at', '<', now()->subDays(30))
            ->whereNotIn('id', ApiGrant::select('client_id'))->delete();
        ApiConsents::prune();
    }
}
