<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\ProviderImpersonation;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\IdentityMergeFeed;
use BWH\AuthManager\Services\Impersonation\Impersonations;
use BWH\AuthManager\Services\ProfileRefreshCredentials;
use BWH\AuthManager\Services\RecoveryHighWater;
use BWH\AuthManager\Support\RelyingApplications;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Laravel\Passport\AccessToken;
use Laravel\Passport\Passport;

class OAuthUserController extends Controller
{
    public function __construct(
        private readonly RelyingApplications $applications,
        private readonly RecoveryHighWater $recovery,
        private readonly ProfileRefreshCredentials $profileRefresh,
    ) {}

    public function __invoke(Request $request): JsonResponse
    {
        $authenticated = $request->user();
        $accessToken = $authenticated instanceof User ? $authenticated->token() : null;
        // A cookie/transient session has no immutable OAuth credential generation.
        abort_unless($accessToken instanceof AccessToken, 401);
        abort_unless($accessToken->can('identity:read'), 403);
        $token = Passport::token()->newQuery()->whereKey($accessToken->oauth_access_token_id)
            ->where('user_id', $authenticated->getAuthIdentifier())
            ->where('client_id', $accessToken->oauth_client_id)
            ->where('revoked', false)->first();
        abort_if($token === null || $token->getAttribute('credential_version') === null, 401);
        $generation = (int) $token->getAttribute('credential_version');
        $user = User::query()->find($authenticated->getAuthIdentifier());
        abort_unless($user instanceof User && $user->canLogin() && $generation === (int) $user->credential_version, 401);
        // A token minted for a provider-issued impersonation (docs/impersonation.md) answers only
        // while the impersonation may still be used, and says so with `act` and `impersonation`.
        $impersonation = app(Impersonations::class)->forAccessToken((string) $token->getKey());
        abort_if($impersonation !== null && app(Impersonations::class)->refusal($impersonation) !== null, 401);

        return response()->json([
            // The account's subject column, never its row id (docs/identity-subjects.md).
            'sub' => $user->providerSubject(),
            // Always preserve the authenticated token's generation, never adopt a reset.
            'credential_version' => $generation,
            // Raised by the operator after restoring the database (docs/recovery.md). A consumer
            // records it with the session and treats a later, higher one as a reason to end it.
            'recovery_epoch' => $this->recovery->epoch(),
            'name' => $user->name,
            'email' => $user->email,
            // Subjects of accounts merged into this one, so an application can find the records it
            // still holds under them before it creates a new account (docs/identity-merges.md).
            ...(($former = app(IdentityMergeFeed::class)->formerSubjects($user)) !== [] ? ['former_subjects' => $former] : []),
            // Present only as true, while the person has proven they receive mail at this
            // address (EmailProof). An unproven address omits it rather than sending false,
            // which consumers refuse by default and which would lock out accounts that never
            // had a way to prove theirs. A consumer that needs proof requires an explicit true.
            ...($user->email_verified_at !== null ? ['email_verified' => true] : []),
            // The applications this person can move between. Sent with the identity rather
            // than from an endpoint of its own so a relying application can cache it in the
            // session it is already establishing, and never has to call back here to render
            // a page. Older clients ignore the key.
            'apps' => $this->applications->forSubject((string) $user->getKey()),
            // How the person authenticated when this token's grant began. Absent when unknown.
            // For an impersonation, how the actor did.
            ...$this->authenticationContext($token),
            ...($impersonation === null ? [] : $this->impersonationClaims($impersonation)),
            // Only when the relying application asks for it: a credential bound to this sign-in
            // that, with the application's own client secret, reads this person's current name and
            // email before their next sign-in (docs/identity-profile-refresh.md). Never for an
            // impersonation, which must not outlive its own short deadline.
            ...($impersonation === null && $request->boolean('profile_refresh')
                && ($refresh = $this->profileRefresh->issue($token, $user)) !== null
                ? ['profile_refresh' => $refresh]
                : []),
        ])->header('Cache-Control', 'private, no-store');
    }

    /**
     * Who is acting (RFC 8693 `act`) and the impersonation itself. An impersonated session moves
     * nowhere else as the target, so it is offered no other applications.
     *
     * @return array{apps: list<never>, act: array{sub: string, name: string}, impersonation: array{id: string, expires_at: string, reason: string}}
     */
    private function impersonationClaims(ProviderImpersonation $impersonation): array
    {
        $actor = User::query()->find($impersonation->actor_id);
        abort_unless($actor instanceof User, 401);

        return [
            'apps' => [],
            'act' => ['sub' => $actor->providerSubject(), 'name' => (string) $actor->name],
            'impersonation' => [
                'id' => $impersonation->public_id,
                'expires_at' => $impersonation->expiresAtIso(),
                'reason' => $impersonation->reason,
            ],
        ];
    }

    /** @return array{auth_time?: int, amr?: list<string>, acr?: string} */
    private function authenticationContext(Model $token): array
    {
        $authTime = $token->getAttribute('auth_time');
        if ($authTime === null) {
            return [];
        }

        $amr = json_decode((string) $token->getAttribute('amr'), true);

        return [
            'auth_time' => (int) $authTime,
            'amr' => is_array($amr) ? array_values(array_filter($amr, 'is_string')) : [],
            'acr' => (string) $token->getAttribute('acr'),
        ];
    }
}
