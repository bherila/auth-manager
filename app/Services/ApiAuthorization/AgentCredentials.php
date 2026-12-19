<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Throwable;

final readonly class AgentCredentials
{
    public function __construct(private AgentAccess $access, private ApiSigningKeys $keys, private RecoveryHighWater $recovery) {}

    public function authorize(User $user, array $pending): string
    {
        $code = Str::random(64);
        $input = $pending['input'];
        $grant = new ApiGrant;
        $grant->forceFill([
            'user_id' => $user->id, 'client_id' => $input['client_id'],
            'api' => $pending['api'], 'resource' => $pending['resource'], 'policy_hash' => $pending['policy_hash'],
            'credential_version' => (int) $user->credential_version, 'recovery_epoch' => $this->recovery->epoch(),
            'authentication' => $pending['authentication'],
            'redirect_uri' => $input['redirect_uri'], 'challenge' => $input['code_challenge'],
            'code_hash' => hash('sha256', $code), 'expires_at' => now()->addMinutes(5),
        ])->save();

        return $code;
    }

    public function exchange(Request $request, array $input): ?array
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

        return DB::transaction(function () use ($request, $candidate, $input, $refresh, $digest): ?array {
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
            $target = $this->access->target($request, $grant->resource);
            abort_unless($target, 503, '', ['Retry-After' => '60']);

            // A spent token revokes the whole grant. Return normally so the deletion commits.
            if (($refresh ? $grant->refresh_hash !== $digest : $grant->access_hash !== null)
                || ! hash_equals($grant->policy_hash, $target['policy_hash'])
                || $grant->credential_version !== (int) $user->credential_version
                || $grant->recovery_epoch !== $this->recovery->epoch()
                || ! $this->access->eligible($user, $target)) {
                $grant->delete();

                return null;
            }

            if ($client->user_id === null) {
                if (DB::table('api_agents')->where('user_id', $user->id)->count() >= 25) {
                    return null;
                }
                ApiGrant::where('client_id', $client->id)->where('user_id', '!=', $user->id)->delete();
            }
            DB::table('api_agents')->where('id', $client->id)->update(['user_id' => $user->id, 'updated_at' => now()]);

            return $this->issue($grant, $user->providerSubject(), $target['definition']['lifetimes']);
        }, 3);
    }

    private function issue(ApiGrant $grant, string $subject, array $limits): array
    {
        $now = now();
        $end = $grant->created_at->copy()->addSeconds($limits['absolute']);
        $ttl = min($limits['access'], $end->timestamp - $now->timestamp);
        abort_if($ttl < 1, 400);
        try {
            $access = $this->keys->sign([
                'iss' => config('auth-manager.issuer'), 'aud' => $grant->resource,
                'sub' => $subject, 'client_id' => $grant->client_id,
                'jti' => (string) Str::uuid(), 'grant_id' => $grant->id,
                'iat' => $now->timestamp, 'nbf' => $now->timestamp, 'exp' => $now->timestamp + $ttl,
                'scope' => 'mcp:use', 'credential_version' => $grant->credential_version,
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
            'token_type' => 'Bearer', 'scope' => 'mcp:use', 'expires_in' => $ttl,
            'access_token' => $access, 'refresh_token' => $renew,
        ];
    }

    public static function prune(): void
    {
        ApiGrant::where('expires_at', '<=', now())->delete();
        DB::table('api_agents')->whereNull('user_id')->where('created_at', '<', now()->subDay())->delete();
        DB::table('api_agents')->whereNotNull('user_id')->where('updated_at', '<', now()->subDays(30))
            ->whereNotIn('id', ApiGrant::select('client_id'))->delete();
    }
}
