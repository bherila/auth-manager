<?php

namespace BWH\AuthManager\OAuth;

use BWH\Auth\OAuth\Server\ResourceAuthCodeRepository;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Models\ProviderImpersonation;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\Impersonation\Impersonations;
use BWH\AuthManager\Services\Impersonation\ImpersonationTokenContext;
use BWH\AuthManager\Services\MinimumSignIn;
use BWH\AuthManager\Services\OAuthAuthenticationContextCarrier;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Services\OAuthCredentialGenerationContext;
use BWH\AuthManager\Services\UserAccountStatusService;
use Illuminate\Support\Facades\DB;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;

class GrantAwareAuthCodeRepository extends ResourceAuthCodeRepository
{
    public function __construct(
        private readonly OAuthClientGrantService $grants,
        private readonly UserAccountStatusService $accounts,
        private readonly OAuthCredentialGenerationContext $credentialGeneration,
    ) {}

    /**
     * The package has already validated the RFC 8707 binding when this hook is
     * reached. Keep this application policy inside that final protocol.
     *
     * @param  list<string>  $scopeIdentifiers
     */
    protected function persistResourceAuthCode(
        AuthCodeEntityInterface $authCodeEntity,
        ?string $resource,
        bool $hasResourceColumn,
        array $scopeIdentifiers,
    ): void {
        $subject = $authCodeEntity->getUserIdentifier();

        if ($subject === null) {
            throw OAuthServerException::accessDenied('A provider account is required.');
        }

        $policy = app(FederationPolicy::class);
        if ($policy->websiteOnly(request()) && ($resource !== null || array_diff($scopeIdentifiers, ['identity:read']) !== [])) {
            throw OAuthServerException::accessDenied('This sign-in permits website access only.');
        }
        $impersonation = app(ImpersonationTokenContext::class)->authorizationFor((string) $subject);
        if ($impersonation !== null) {
            $this->persistImpersonationAuthCode($authCodeEntity, $hasResourceColumn, $resource, $scopeIdentifiers, $impersonation);

            return;
        }

        DB::transaction(function () use ($authCodeEntity, $hasResourceColumn, $resource, $scopeIdentifiers, $subject): void {
            $user = User::query()->whereKey($subject)->lockForUpdate()->first();
            $sessionVersion = request()->hasSession()
                ? request()->session()->get(EnsureCredentialVersion::SESSION_KEY)
                : null;

            if (! $user instanceof User
                || ! $user->canLogin() || ! app(FederationPolicy::class)->browserAllowed(request(), $user)
                || ! is_int($sessionVersion)
                || $sessionVersion !== (int) $user->credential_version) {
                throw OAuthServerException::accessDenied('The authenticated session is no longer valid.');
            }
            $this->assertMinimumSignIn($authCodeEntity, $user);

            parent::persistResourceAuthCode($authCodeEntity, $resource, $hasResourceColumn, $scopeIdentifiers);
            DB::table('oauth_auth_codes')
                ->where('id', $authCodeEntity->getIdentifier())
                ->update(['credential_version' => $sessionVersion, ...$this->sessionAuthenticationColumns($user)]);
        });
    }

    protected function isApplicationAuthCodeRevoked(string $codeId): bool
    {
        $code = Passport::authCode()->newQuery()->whereKey($codeId)->first();

        if ($code === null) {
            return true;
        }

        $subject = (string) $code->getAttribute('user_id');
        $currentVersion = $this->accounts->credentialVersionIfActive($subject);

        if ($currentVersion === null
            || $currentVersion !== (int) $code->getAttribute('credential_version')
            || ! $this->grants->allows($subject, (string) $code->getAttribute('client_id'))) {
            return true;
        }

        // Raised since the code was issued: signing in again takes a moment, and no connection starts below it.
        $application = app(MinimumSignIn::class)->forClient((string) $code->getAttribute('client_id'));
        if (! MinimumSignIn::reached($application?->minimum_sign_in, $code->getAttribute('acr'))) {
            return true;
        }

        // A code issued for an impersonation is exchanged once, while the impersonation may
        // still be used, for the client it was launched for (docs/impersonation.md).
        $impersonation = app(Impersonations::class)->forAuthCode($codeId);
        if ($impersonation !== null) {
            if ($impersonation->access_token_id !== null
                || (string) $impersonation->target_id !== $subject
                || $impersonation->oauth_client_id !== (string) $code->getAttribute('client_id')
                || app(Impersonations::class)->refusal($impersonation) !== null) {
                return true;
            }
            app(ImpersonationTokenContext::class)->exchanging($subject, $impersonation);
        }

        $this->credentialGeneration->expect($subject, $currentVersion);
        app(OAuthAuthenticationContextCarrier::class)->carry($subject, [
            'auth_time' => $code->getAttribute('auth_time'),
            'amr' => $code->getAttribute('amr'),
            'acr' => $code->getAttribute('acr'),
        ], starts: true);

        return false;
    }

    /**
     * The code for an impersonation is the target's: their current credential generation, so a
     * reset of the target refuses its exchange. The session that asked for it is the actor's, so
     * it must still be the actor's current generation, and its authentication context, the
     * actor's, is what the code carries: it is how the person at the keyboard authenticated.
     *
     * @param  list<string>  $scopeIdentifiers
     */
    private function persistImpersonationAuthCode(AuthCodeEntityInterface $authCodeEntity, bool $hasResourceColumn, ?string $resource, array $scopeIdentifiers, ProviderImpersonation $impersonation): void
    {
        if ($scopeIdentifiers !== [Impersonations::SCOPE]) {
            throw OAuthServerException::accessDenied('An impersonation allows only reading the identity.');
        }

        DB::transaction(function () use ($authCodeEntity, $hasResourceColumn, $resource, $scopeIdentifiers, $impersonation): void {
            $target = User::query()->whereKey($impersonation->target_id)->lockForUpdate()->first();
            $actor = User::query()->whereKey($impersonation->actor_id)->lockForUpdate()->first();
            $sessionVersion = request()->hasSession()
                ? request()->session()->get(EnsureCredentialVersion::SESSION_KEY)
                : null;

            if (! $target instanceof User || ! $target->canLogin() || app(FederationPolicy::class)->required($target)
                || (int) $target->credential_version !== $impersonation->target_credential_version
                || ! $actor instanceof User || ! $actor->canLogin()
                || ! is_int($sessionVersion) || $sessionVersion !== (int) $actor->credential_version
                || $sessionVersion !== $impersonation->actor_credential_version) {
                throw OAuthServerException::accessDenied('The authenticated session is no longer valid.');
            }
            $this->assertMinimumSignIn($authCodeEntity, $actor);

            parent::persistResourceAuthCode($authCodeEntity, $resource, $hasResourceColumn, $scopeIdentifiers);
            DB::table('oauth_auth_codes')
                ->where('id', $authCodeEntity->getIdentifier())
                ->update(['credential_version' => (int) $target->credential_version, ...$this->sessionAuthenticationColumns($actor)]);
            $bound = ProviderImpersonation::query()->whereKey($impersonation->getKey())
                ->whereNull('auth_code_id')->whereNull('ended_at')
                ->update(['auth_code_id' => $authCodeEntity->getIdentifier(), 'updated_at' => now()]);
            if ($bound !== 1) {
                throw OAuthServerException::accessDenied('The impersonation already issued its code.');
            }
        });
    }

    /** EnforceAuthenticationRequest asks for a stronger sign-in first; this holds whatever led here. */
    private function assertMinimumSignIn(AuthCodeEntityInterface $code, User $signedIn): void
    {
        $application = app(MinimumSignIn::class)->forClient($code->getClient()->getIdentifier());
        if (! MinimumSignIn::reached($application?->minimum_sign_in, AuthenticationContext::for(request(), $signedIn)['acr'] ?? null)) {
            throw OAuthServerException::accessDenied('The application needs a stronger sign-in.');
        }
    }

    /** @return array{auth_time: int|null, amr: string|null, acr: string|null} */
    private function sessionAuthenticationColumns(User $user): array
    {
        $context = AuthenticationContext::for(request(), $user);

        return [
            'auth_time' => $context['auth_time'] ?? null,
            'amr' => $context === null ? null : json_encode($context['amr'], JSON_THROW_ON_ERROR),
            'acr' => $context['acr'] ?? null,
        ];
    }
}
