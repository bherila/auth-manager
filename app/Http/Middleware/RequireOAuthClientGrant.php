<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Laravel\Passport\Bridge\Client;
use Laravel\Passport\Bridge\Scope;
use Laravel\Passport\Bridge\User;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

class RequireOAuthClientGrant
{
    public function __construct(private readonly OAuthClientGrantService $grants) {}

    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();
        // A decision on the consent page answers a stored authorization and names no client itself.
        $clientId = $request->isMethodSafe() ? $request->input('client_id') : ($this->pendingClientId($request) ?? $request->input('client_id'));

        if (! $user instanceof Authenticatable || ! is_string($clientId) || $clientId === '') {
            return $next($request);
        }

        $client = PassportClient::query()->whereKey($clientId)->where('revoked', false)->first();

        if (! $client instanceof PassportClient) {
            return $next($request);
        }

        $subject = (string) $user->getAuthIdentifier();

        if ($this->grants->allows($subject, $clientId)) {
            return $next($request);
        }

        if ($request->isMethod('GET') && ! $request->expectsJson()) {
            return redirect()->route('auth-manager.applications', ['access_denied' => 1])
                ->header('Cache-Control', 'private, no-store');
        }

        return response()->view('oauth.client-access-denied', [
            'clientName' => (string) $client->name,
        ], 403);
    }

    /** The client of the authorization waiting in the session, read without consuming it. */
    private function pendingClientId(Request $request): ?string
    {
        $pending = $request->hasSession() ? $request->session()->get('authRequest') : null;
        if (! is_string($pending) || $pending === '') {
            return null;
        }

        try {
            // The classes Passport itself allows when it reads the same value back.
            $authorization = unserialize($pending, ['allowed_classes' => [
                AuthorizationRequest::class,
                Client::class,
                Scope::class,
                User::class,
            ]]);
        } catch (Throwable) {
            return null;
        }

        return $authorization instanceof AuthorizationRequest ? (string) $authorization->getClient()->getIdentifier() : null;
    }
}
