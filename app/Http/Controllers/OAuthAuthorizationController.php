<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Impersonation\ImpersonationRefused;
use BWH\AuthManager\Services\Impersonation\Impersonations;
use BWH\AuthManager\Services\Impersonation\ImpersonationTokenContext;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Laravel\Passport\Bridge\Scope;
use Laravel\Passport\Bridge\User as BridgeUser;
use Laravel\Passport\Contracts\AuthorizationViewResponse;
use Laravel\Passport\Http\Controllers\AuthorizationController;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Symfony\Component\HttpFoundation\Response;

/**
 * Passport's authorization endpoint, unchanged, except for a request carrying a provider-issued
 * impersonation handle (docs/impersonation.md).
 *
 * Such a request is the application's ordinary authorization-code flow started from the launch
 * URL the provider opened. The signed-in person must be the actor who started it; the handle is
 * spent; and the code is issued for the target, with `identity:read` only and no consent screen.
 * Anything refused goes back to the client's validated redirect URI as `access_denied`.
 */
final class OAuthAuthorizationController extends AuthorizationController
{
    /** Set on a request handled as an impersonation, so the actor's own sign-in is not audited for it. */
    public const IMPERSONATION_ATTRIBUTE = 'auth_manager.impersonation_authorization';

    public function authorize(
        ServerRequestInterface $psrRequest,
        Request $request,
        ResponseInterface $psrResponse,
        AuthorizationViewResponse $viewResponse,
    ): Response|AuthorizationViewResponse {
        if (! $request->query->has(Impersonations::PARAMETER)) {
            return parent::authorize($psrRequest, $request, $psrResponse, $viewResponse);
        }

        $request->attributes->set(self::IMPERSONATION_ATTRIBUTE, true);
        $authRequest = $this->withErrorHandling(
            fn (): AuthorizationRequestInterface => $this->server->validateAuthorizationRequest($psrRequest),
            false,
        );
        if ($this->guard->guest()) {
            $this->promptForLogin($request);
        }
        $actor = $this->guard->user();
        $client = PassportClient::query()->find($authRequest->getClient()->getIdentifier());
        abort_unless($actor instanceof User && $client instanceof PassportClient, 403);

        try {
            $impersonation = app(Impersonations::class)->authorize(
                $request,
                $actor,
                $request->query(Impersonations::PARAMETER),
                $client,
                $authRequest->getCodeChallenge() === null ? null : $authRequest->getCodeChallengeMethod(),
                array_values(array_map(static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(), $authRequest->getScopes())),
            );
        } catch (ImpersonationRefused $refused) {
            return $this->refused($authRequest, $refused);
        }

        $authRequest->setUser(new BridgeUser((string) $impersonation->target_id));
        $authRequest->setScopes([new Scope(Impersonations::SCOPE)]);
        app(ImpersonationTokenContext::class)->authorizing($impersonation);

        return $this->approveRequest($authRequest, $psrResponse);
    }

    /** Back to the client at its validated redirect URI, as an OAuth error response. */
    private function refused(AuthorizationRequestInterface $authRequest, ImpersonationRefused $refused): RedirectResponse
    {
        $uri = $authRequest->getRedirectUri();
        if ($uri === null) {
            $registered = $authRequest->getClient()->getRedirectUri();
            $uri = is_array($registered) ? ($registered[0] ?? null) : $registered;
        }
        abort_unless(is_string($uri) && $uri !== '', 403, __($refused->getMessage()));

        return redirect()->away($uri.(str_contains($uri, '?') ? '&' : '?').http_build_query(array_filter([
            'error' => 'access_denied',
            'error_description' => $refused->getMessage(),
            'state' => $authRequest->getState(),
        ], static fn (?string $value): bool => $value !== null && $value !== '')))->header('Cache-Control', 'private, no-store');
    }
}
