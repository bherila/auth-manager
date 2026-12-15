<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\Auth\OAuth\Server\OAuthAuthorizationResponseIssuer;
use Closure;
use Illuminate\Http\Exceptions\HttpResponseException;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * The identity profile can opt into RFC 9207 without enabling resource-bound issuance.
 * Use auth-laravel's metadata and redirect formatter in isolation. Passport and the
 * authorization request itself always run under the ordinary identity profile.
 */
final class IdentityResponseIssuer
{
    public function handle(Request $request, Closure $next, string $mode = 'response'): Response
    {
        abort_unless(config('auth-manager.identity_response_issuer'), 404);

        if ($mode === 'metadata') {
            return $this->withFormatter(fn () => $next($request));
        }
        try {
            $response = $next($request);
        } catch (HttpResponseException $exception) {
            $response = $exception->getResponse();
        }

        return $this->withFormatter(fn () => OAuthAuthorizationResponseIssuer::decorate($response));
    }

    private function withFormatter(Closure $format): Response
    {
        $enabled = config('bherila-auth.oauth_server.enabled');
        try {
            config(['bherila-auth.oauth_server.enabled' => true]);

            return $format();
        } finally {
            config(['bherila-auth.oauth_server.enabled' => $enabled]);
        }
    }
}
