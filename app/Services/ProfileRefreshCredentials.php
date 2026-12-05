<?php

namespace BWH\AuthManager\Services;

use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\ProviderSubjects;
use BWH\AuthManager\Support\ReconciliationClientRegistry;
use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;
use SensitiveParameter;

/**
 * The credential a relying application presents to refresh one person's name and email between
 * sign-ins (docs/identity-profile-refresh.md).
 *
 * It is anchored to the access token of that person's own sign-in: the token row records the
 * person, the client and the credential generation the sign-in was made under, and every path
 * that ends a login (a password or credential reset, a grant removal, a provider administrator
 * change, an identity purge) already revokes or deletes that row. Nothing new is stored. The
 * credential is the row's id with a MAC over the row's binding, so it cannot be made for another
 * row, client, person or generation, and is useless without the client's own secret.
 *
 * Its lifetime runs from the sign-in and is never extended: verifying it issues nothing new.
 */
final class ProfileRefreshCredentials
{
    private const VERSION = 'v1';

    /** At most this long; anything longer is refused before any lookup. */
    public const MAX_LENGTH = 256;

    public function __construct(private readonly ReconciliationClientRegistry $registry) {}

    /**
     * The credential for the access token `$token` that `$user` just used to read their own
     * identity, or null when this client cannot use one or the feature is off.
     *
     * @return array{token: string, expires_at: int}|null
     */
    public function issue(Model $token, User $user): ?array
    {
        $tokenId = (string) $token->getKey();
        $clientId = (string) $token->getAttribute('client_id');
        $generation = $token->getAttribute('credential_version');
        $expiresAt = $this->expiresAt($token->getAttribute('created_at'));
        if ($expiresAt === null || $generation === null || ! self::validTokenId($tokenId)
            || (string) $token->getAttribute('user_id') !== (string) $user->getKey()) {
            return null;
        }
        $client = PassportClient::query()->whereKey($clientId)->first();
        if (! $client instanceof PassportClient || ! $this->eligible($client)) {
            return null;
        }
        $mac = $this->mac($tokenId, $clientId, (string) $user->getKey(), (int) $generation);
        if ($mac === null) {
            return null;
        }

        return ['token' => self::VERSION.'.'.$tokenId.'.'.$mac, 'expires_at' => $expiresAt->getTimestamp()];
    }

    /**
     * The person `$subject` names, when `$credential` was issued to `$client` for that person's
     * sign-in, that sign-in's token is unrevoked and within the credential's lifetime, its
     * generation is still the account's current one, the account can sign in and the client
     * still holds an explicit grant to it. Null otherwise, for every reason alike.
     */
    public function verify(PassportClient $client, string $subject, #[SensitiveParameter] string $credential): ?User
    {
        if (! $this->eligible($client) || ! ProviderSubjects::valid($subject) || strlen($credential) > self::MAX_LENGTH) {
            return null;
        }
        $parts = explode('.', $credential);
        if (count($parts) !== 3 || $parts[0] !== self::VERSION || ! self::validTokenId($parts[1]) || $parts[2] === '') {
            return null;
        }
        [, $tokenId, $presented] = $parts;

        $token = DB::table('oauth_access_tokens')->where('id', $tokenId)
            ->where('client_id', (string) $client->getKey())
            ->where('revoked', false)
            ->first(['id', 'user_id', 'client_id', 'credential_version', 'created_at']);
        if ($token === null || $token->credential_version === null || $token->user_id === null
            || $this->expiresAt($token->created_at)?->isFuture() !== true) {
            return null;
        }
        $expected = $this->mac((string) $token->id, (string) $token->client_id, (string) $token->user_id, (int) $token->credential_version);
        if ($expected === null || ! hash_equals($expected, $presented)) {
            return null;
        }

        $user = User::query()->whereProviderSubject($subject)->first();
        // The credential must belong to the subject asked about: a client cannot present one
        // person's credential to read another's profile.
        if (! $user instanceof User || ! hash_equals($user->providerSubject(), $subject)
            || (string) $user->getKey() !== (string) $token->user_id || ! $user->canLogin()
            // The sign-in's generation, immutable: a reset since then ends the credential.
            || (int) $user->credential_version !== (int) $token->credential_version) {
            return null;
        }
        $granted = DB::table('oauth_client_grants')
            ->where('subject', $user->getKey())
            ->where('oauth_client_id', (string) $client->getKey())
            ->exists();

        return $granted ? $user : null;
    }

    /** A static, confidential relying application: never a dynamically registered client. */
    public function eligible(PassportClient $client): bool
    {
        $dynamicColumn = config('bherila-auth.oauth_server.dynamic_clients.registered_at_column', 'dynamically_registered_at');

        return is_string($dynamicColumn) && $dynamicColumn !== ''
            && $client->getAttribute($dynamicColumn) === null
            && $this->registry->isParticipant($client);
    }

    private function expiresAt(mixed $createdAt): ?CarbonImmutable
    {
        $days = (int) config('auth-manager.reconciliation.profile_refresh_days', 0);
        if ($days <= 0 || $createdAt === null || $createdAt === '') {
            return null;
        }

        return CarbonImmutable::parse($createdAt)->addDays(min(90, $days));
    }

    private function mac(string $tokenId, string $clientId, string $userId, int $generation): ?string
    {
        $key = (string) config('app.key');
        if ($key === '') {
            return null;
        }

        $mac = hash_hmac('sha256', implode("\0", ['auth-manager-profile-refresh', self::VERSION, $tokenId, $clientId, $userId, (string) $generation]), $key, true);

        return rtrim(strtr(base64_encode($mac), '+/', '-_'), '=');
    }

    private static function validTokenId(string $tokenId): bool
    {
        return preg_match('/^[A-Za-z0-9_-]{1,100}$/D', $tokenId) === 1;
    }
}
