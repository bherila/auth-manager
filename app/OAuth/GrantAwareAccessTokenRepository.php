<?php

namespace BWH\AuthManager\OAuth;

use BWH\Auth\OAuth\Server\ResourceAccessTokenRepository;
use BWH\AuthManager\Models\ProviderImpersonation;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Impersonation\Impersonations;
use BWH\AuthManager\Services\Impersonation\ImpersonationTokenContext;
use BWH\AuthManager\Services\MinimumSignIn;
use BWH\AuthManager\Services\OAuthAuthenticationContextCarrier;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Services\OAuthCredentialGenerationContext;
use BWH\AuthManager\Services\UserAccountStatusService;
use DateTimeImmutable;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Support\Facades\DB;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;

class GrantAwareAccessTokenRepository extends ResourceAccessTokenRepository
{
    public function __construct(
        Dispatcher $events,
        private readonly OAuthClientGrantService $grants,
        private readonly UserAccountStatusService $accounts,
        private readonly OAuthCredentialGenerationContext $credentialGeneration,
    ) {
        parent::__construct($events);
    }

    protected function isApplicationAccessTokenRevoked(string $tokenId): bool
    {
        $token = Passport::token()->newQuery()->whereKey($tokenId)->first();

        if ($token === null || Passport::client()->newQuery()
            ->whereKey($token->getAttribute('client_id'))
            ->where('revoked', false)
            ->doesntExist()) {
            return true;
        }

        $subject = $token->getAttribute('user_id');

        if ($subject === null) {
            return false;
        }

        $subject = (string) $subject;
        $currentVersion = $this->accounts->credentialVersionIfActive($subject);

        if ($currentVersion === null
            || $currentVersion !== (int) $token->getAttribute('credential_version')
            || ! $this->grants->allows($subject, (string) $token->getAttribute('client_id'))) {
            return true;
        }

        // A token minted for an impersonation lasts only while the impersonation may be used.
        $impersonation = app(Impersonations::class)->forAccessToken($tokenId);

        return $impersonation !== null && app(Impersonations::class)->refusal($impersonation) !== null;
    }

    protected function persistResourceAccessToken(
        AccessTokenEntityInterface $accessTokenEntity,
        ?string $resource,
        bool $hasResourceColumn,
    ): void {
        $this->persistForActiveGrantedSubject(
            $accessTokenEntity,
            function () use ($accessTokenEntity, $resource, $hasResourceColumn): void {
                parent::persistResourceAccessToken($accessTokenEntity, $resource, $hasResourceColumn);
            },
        );
    }

    protected function persistUnboundAccessToken(AccessTokenEntityInterface $accessTokenEntity): void
    {
        $this->persistForActiveGrantedSubject(
            $accessTokenEntity,
            function () use ($accessTokenEntity): void {
                parent::persistUnboundAccessToken($accessTokenEntity);
            },
        );
    }

    /** @param callable(): void $persist */
    private function persistForActiveGrantedSubject(AccessTokenEntityInterface $accessTokenEntity, callable $persist): void
    {
        $subject = $accessTokenEntity->getUserIdentifier();

        if ($subject === null) {
            $persist();

            return;
        }

        $clientId = $accessTokenEntity->getClient()->getIdentifier();
        $expectedVersion = $this->credentialGeneration->expectedFor((string) $subject);
        $impersonation = app(ImpersonationTokenContext::class)->exchangeFor((string) $subject);
        if ($impersonation !== null) {
            $this->limitToImpersonation($accessTokenEntity, $impersonation);
        }

        $stopped = DB::transaction(function () use ($accessTokenEntity, $clientId, $expectedVersion, $impersonation, $persist, $subject): ?array {
            $user = User::query()->whereKey($subject)->lockForUpdate()->first();

            if (! $user instanceof User
                || ! $user->canLogin()
                || $expectedVersion === null
                || $expectedVersion !== (int) $user->credential_version) {
                throw OAuthServerException::accessDenied('The provider credentials changed during token issuance.');
            }

            if (! $this->grants->allows((string) $subject, $clientId, lockForUpdate: true)) {
                throw OAuthServerException::accessDenied('Application access has been removed.');
            }
            $authentication = app(OAuthAuthenticationContextCarrier::class);
            $columns = $authentication->columnsFor((string) $subject);
            // Raised since the code or refresh token was checked. Saving a level takes this lock.
            $starts = $authentication->starts((string) $subject);
            $application = $starts === null ? null : app(MinimumSignIn::class)->forClient($clientId);
            if (! MinimumSignIn::reached($starts ? $application?->minimum_sign_in : $application?->minimum_sign_in_on_refresh, $columns['acr'])) {
                return $starts ? throw OAuthServerException::accessDenied('The application needs a stronger sign-in.') : [$user, $application->key];
            }

            $persist();
            DB::table('oauth_access_tokens')
                ->where('id', $accessTokenEntity->getIdentifier())
                ->update([
                    'credential_version' => $expectedVersion,
                    // Carried unchanged: a refresh doesn't authenticate anyone.
                    ...$columns,
                ]);
            if ($impersonation !== null && ProviderImpersonation::query()->whereKey($impersonation->getKey())
                ->whereNull('access_token_id')->whereNull('ended_at')
                ->update(['access_token_id' => $accessTokenEntity->getIdentifier(), 'updated_at' => now()]) !== 1) {
                throw OAuthServerException::accessDenied('The impersonation already issued its token.');
            }

            return null;
        });

        // The refresh token is spent by now, so the connection has ended. Recorded outside, so that it's kept.
        if ($stopped !== null) {
            app(MinimumSignIn::class)->auditStopped(request(), $stopped[0], $clientId, $stopped[1]);
            throw OAuthServerException::invalidGrant();
        }
    }

    /**
     * An impersonation's token reads the identity only, and lasts no longer than the
     * impersonation itself (docs/impersonation.md).
     */
    private function limitToImpersonation(AccessTokenEntityInterface $accessTokenEntity, ProviderImpersonation $impersonation): void
    {
        $scopes = array_map(static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(), $accessTokenEntity->getScopes());
        if ($scopes !== [Impersonations::SCOPE]) {
            throw OAuthServerException::accessDenied('An impersonation allows only reading the identity.');
        }
        $deadline = (new DateTimeImmutable)->setTimestamp($impersonation->expires_at);
        if ($accessTokenEntity->getExpiryDateTime() > $deadline) {
            $accessTokenEntity->setExpiryDateTime($deadline);
        }
    }
}
