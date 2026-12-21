<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\ApiConsent;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\User;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

/**
 * Consent per person, client and API, shown with the catalog's text (docs/api-authorization.md, section 4).
 *
 * A consent is all-or-nothing for the scopes one request asks for. It stays valid while the
 * text the person saw is unchanged: an edited description, a scope newly marked sensitive or a
 * renamed API asks again.
 */
final class ApiConsents
{
    public const REVOKED_EVENT = 'api_consent_revoked';

    /**
     * The scopes one request asks for, sorted, or null when this resource cannot give them.
     * An omitted scope asks for what the resource requires, and nothing more.
     *
     * @param  array{scopes: list<string>, requires: list<string>}  $target
     * @return list<string>|null
     */
    public static function requested(mixed $scope, array $target): ?array
    {
        if ($scope === null) {
            $names = $target['requires'];
        } elseif (! is_string($scope) || strlen($scope) > 2048 || trim($scope) === '') {
            return null;
        } else {
            $names = array_values(array_unique(preg_split('/ +/', trim($scope))));
        }
        if (array_diff($names, $target['scopes']) || array_diff($target['requires'], $names)) {
            return null;
        }
        sort($names);

        return $names;
    }

    /**
     * The digest of the text a person sees when consenting to these scopes.
     *
     * @param  array<string, mixed>  $api
     * @param  list<string>  $scopes
     */
    public static function textHash(string $key, array $api, array $scopes): string
    {
        $text = [];
        foreach ($scopes as $scope) {
            $definition = $api['scopes'][$scope] ?? null;
            if (is_array($definition)) {
                ksort($definition);
            }
            $text[$scope] = $definition;
        }
        ksort($text);

        return hash('sha256', json_encode([$key, $api['application'], $api['name'], $text], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /**
     * Whether an unrevoked consent, given for the text shown now, covers every one of these scopes.
     *
     * @param  array<string, mixed>  $api
     * @param  list<string>  $scopes
     */
    public function covers(User $user, string $client, string $key, array $api, array $scopes): bool
    {
        $consent = $this->current($user, $client, $key);

        return $consent !== null && $consent->revoked_at === null && ! array_diff($scopes, $consent->scopes)
            && hash_equals($consent->text_hash, self::textHash($key, $api, $consent->scopes));
    }

    /**
     * Record approval of these scopes. A still-valid consent keeps its earlier scopes too.
     *
     * @param  array<string, mixed>  $api
     * @param  list<string>  $scopes
     */
    public function record(User $user, string $client, string $key, array $api, array $scopes): void
    {
        try {
            $this->write($user, $client, $key, $api, $scopes);
        } catch (UniqueConstraintViolationException) {
            // A concurrent first approval created the row; update it instead.
            $this->write($user, $client, $key, $api, $scopes);
        }
    }

    /**
     * Revoke the consent and every grant made under it, for the person or for an administrator
     * acting on their account. Returns whether anything was live.
     */
    public function revoke(User $user, string $client, string $key, Request $request, ?User $administrator = null): bool
    {
        $ended = DB::transaction(function () use ($user, $client, $key): bool {
            // The order AgentCredentials::exchange() locks in, so a refresh in progress finishes
            // first and its grant is then deleted, or waits and finds none.
            User::whereKey($user->id)->lockForUpdate()->first();
            DB::table('api_agents')->where('id', $client)->lockForUpdate()->first();
            $consents = ApiConsent::where('user_id', $user->id)->where('client_id', $client)->where('api', $key)
                ->whereNull('revoked_at')->update(['revoked_at' => now(), 'updated_at' => now()]);
            $grants = ApiGrant::where('user_id', $user->id)->where('client_id', $client)->where('api', $key)->delete();

            return $consents + $grants > 0;
        }, 3);
        if ($ended) {
            AuthAuditLog::create([
                'user_id' => $user->getKey(), 'acting_user_id' => ($administrator ?? $user)->getKey(), 'email' => $user->email,
                'event' => self::REVOKED_EVENT, 'succeeded' => true, 'auth_method' => $administrator ? 'admin' : null,
                'ip_address' => ClientIp::resolve($request), 'user_agent' => $request->userAgent(),
                'session_id' => $request->session()->getId(),
                'metadata' => ['client_id' => $client, 'api' => $key],
            ]);
        }

        return $ended;
    }

    /** Delete the person's registrations that no API is connected through any more, or just this one. */
    public function removeUnused(User $user, ?string $client = null): int
    {
        return DB::table('api_agents')->where('user_id', $user->id)
            ->when($client !== null, fn ($query) => $query->where('id', $client))
            ->whereNotExists(fn ($query) => $query->from('api_consents')->whereColumn('api_consents.client_id', 'api_agents.id')->whereNull('revoked_at'))
            ->whereNotExists(fn ($query) => $query->from('api_grants')->whereColumn('api_grants.client_id', 'api_agents.id'))
            ->delete();
    }

    /** Note use at most every five minutes, so a busy client does not write on every refresh. */
    public function used(ApiGrant $grant): void
    {
        ApiConsent::where('user_id', $grant->user_id)->where('client_id', $grant->client_id)->where('api', $grant->api)
            ->whereNull('revoked_at')
            ->where(fn ($query) => $query->whereNull('last_used_at')->orWhere('last_used_at', '<', now()->subMinutes(5)))
            ->update(['last_used_at' => now()]);
    }

    /** Revoked consents stay visible to their owner for 90 days. */
    public static function prune(): void
    {
        ApiConsent::whereNotNull('revoked_at')->where('revoked_at', '<', now()->subDays(90))->delete();
    }

    private function current(User $user, string $client, string $key): ?ApiConsent
    {
        return ApiConsent::where('user_id', $user->id)->where('client_id', $client)->where('api', $key)->first();
    }

    /**
     * @param  array<string, mixed>  $api
     * @param  list<string>  $scopes
     */
    private function write(User $user, string $client, string $key, array $api, array $scopes): void
    {
        DB::transaction(function () use ($user, $client, $key, $api, $scopes): void {
            $consent = ApiConsent::where('user_id', $user->id)->where('client_id', $client)->where('api', $key)
                ->lockForUpdate()->first();
            $now = now();
            $valid = $consent && $consent->revoked_at === null
                && hash_equals($consent->text_hash, self::textHash($key, $api, $consent->scopes));
            if ($valid) {
                $scopes = array_values(array_unique([...$consent->scopes, ...$scopes]));
            } else {
                $consent ??= (new ApiConsent)->forceFill(['user_id' => $user->id, 'client_id' => $client, 'api' => $key]);
                $consent->forceFill(['first_granted_at' => $now, 'last_used_at' => null]);
            }
            sort($scopes);
            $consent->forceFill([
                'scopes' => $scopes, 'text_hash' => self::textHash($key, $api, $scopes),
                'last_granted_at' => $now, 'revoked_at' => null,
            ])->save();
        });
    }
}
