<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\Auth\Contracts\AuthAuditLogger;
use BWH\AuthManager\Http\Controllers\OAuthAuthorizationController;
use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class AuditOAuthAuthorization
{
    public function __construct(private readonly AuthAuditLogger $auditLogger) {}

    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);
        $user = $request->user();

        // A code issued for an impersonation is the target's, not a sign-in by the actor; the
        // impersonation records its own audit events (docs/impersonation.md).
        if ($user instanceof Authenticatable && $this->issuedAuthorizationCode($response)
            && $request->attributes->get(OAuthAuthorizationController::IMPERSONATION_ATTRIBUTE) !== true) {
            $this->auditLogger->loginSucceeded($request, $user, 'oauth_authorize');
        }

        return $response;
    }

    private function issuedAuthorizationCode(Response $response): bool
    {
        $location = $response->headers->get('Location');

        if (! is_string($location)) {
            return false;
        }

        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);

        return is_string($query['code'] ?? null) && $query['code'] !== '';
    }
}
