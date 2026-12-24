<?php

namespace BWH\AuthManager\OAuth;

use BWH\Auth\OAuth\Server\ResourceRefreshTokenRepository;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Impersonation\Impersonations;
use BWH\AuthManager\Services\Impersonation\ImpersonationTokenContext;
use BWH\AuthManager\Services\MinimumSignIn;
use BWH\AuthManager\Services\OAuthAuthenticationContextCarrier;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Services\OAuthCredentialGenerationContext;
use BWH\AuthManager\Services\UserAccountStatusService;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Support\Facades\DB;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;

class GrantAwareRefreshTokenRepository extends ResourceRefreshTokenRepository
{
    public function __construct(
        Dispatcher $events,
        private readonly OAuthClientGrantService $grants,
        private readonly UserAccountStatusService $accounts,
        private readonly OAuthCredentialGenerationContext $credentialGeneration,
    ) {
        parent::__construct($events);
    }

    /**
     * No refresh token is issued with an impersonation's token: it ends when its access token
     * does (docs/impersonation.md). League skips the refresh token when this returns null.
     */
    public function getNewRefreshToken(): ?RefreshTokenEntityInterface
    {
        if (app(ImpersonationTokenContext::class)->exchangingAny()) {
            return null;
        }

        return parent::getNewRefreshToken();
    }

    protected function isApplicationRefreshTokenRevoked(string $tokenId): bool
    {
        $token = DB::table('oauth_refresh_tokens as refresh_tokens')
            ->join('oauth_access_tokens as access_tokens', 'access_tokens.id', '=', 'refresh_tokens.access_token_id')
            ->where('refresh_tokens.id', $tokenId)
            ->select([
                'refresh_tokens.access_token_id',
                'access_tokens.user_id',
                'access_tokens.client_id',
                'access_tokens.credential_version',
                'access_tokens.auth_time',
                'access_tokens.amr',
                'access_tokens.acr',
            ])
            ->first();

        if ($token === null) {
            return true;
        }

        // Never issued for an impersonation; refused should one ever exist.
        if (app(Impersonations::class)->forAccessToken((string) $token->access_token_id) !== null) {
            return true;
        }

        $subject = (string) $token->user_id;
        $currentVersion = $this->accounts->credentialVersionIfActive($subject);

        if ($currentVersion === null
            || $currentVersion !== (int) $token->credential_version
            || ! $this->grants->allows($subject, (string) $token->client_id)) {
            return true;
        }
        if ($this->stoppedByMinimumSignIn($tokenId, $token)) {
            return true;
        }

        $this->credentialGeneration->expect($subject, $currentVersion);
        app(OAuthAuthenticationContextCarrier::class)->carry($subject, [
            'auth_time' => $token->auth_time,
            'amr' => $token->amr,
            'acr' => $token->acr,
        ]);

        return false;
    }

    /**
     * Whether the sign-in this token came from is below what the application now accepts for its
     * existing connections (docs/minimum-sign-in.md). The token is then spent for good.
     */
    private function stoppedByMinimumSignIn(string $tokenId, object $token): bool
    {
        $application = app(MinimumSignIn::class)->forClient((string) $token->client_id);
        if (MinimumSignIn::reached($application?->minimum_sign_in_on_refresh, $token->acr)) {
            return false;
        }
        DB::transaction(function () use ($tokenId, $token, $application): void {
            if (DB::table('oauth_refresh_tokens')->where('id', $tokenId)->where('revoked', false)->update(['revoked' => true]) === 1
                && ($user = User::query()->find($token->user_id)) instanceof User) {
                app(MinimumSignIn::class)->auditStopped(request(), $user, (string) $token->client_id, $application->key);
            }
        });

        return true;
    }
}
