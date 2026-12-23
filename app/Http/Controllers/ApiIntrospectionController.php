<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Services\ApiAuthorization\ApiIntrospectionCredentials;
use BWH\AuthManager\Services\ApiAuthorization\ApiTokenIntrospection;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;

/** RFC 7662 introspection of API tokens, one credential per API (docs/api-authorization.md). */
final class ApiIntrospectionController
{
    private const HEADERS = ['Cache-Control' => 'no-store', 'Pragma' => 'no-cache'];

    private const RESPONSE_CLAIMS = ['iss', 'sub', 'aud', 'client_id', 'scope', 'jti', 'iat', 'nbf', 'exp',
        'auth_time', 'amr', 'acr', 'credential_version'];

    public function __invoke(Request $request, ApiIntrospectionCredentials $credentials, ApiTokenIntrospection $introspection): JsonResponse
    {
        if ($request->query() || $request->getContentTypeFormat() !== 'form' || strlen($request->getContent()) > 16384) {
            return $this->error('invalid_request', 400);
        }
        // Checked first, so other callers' failures from a shared address never refuse a valid
        // credential. It costs a lookup and one SHA-256 of a bounded secret, and the route's own
        // throttle bounds every caller.
        $credential = $credentials->authenticate($request);
        if ($credential === false) {
            return $this->error('invalid_request', 400);
        }
        if ($credential === null) {
            $failures = 'api-introspection-failures:'.$request->ip();
            if (RateLimiter::tooManyAttempts($failures, 30)) {
                return $this->busy(RateLimiter::availableIn($failures));
            }
            RateLimiter::hit($failures, 60);

            return $this->error('invalid_client', 401, $request->headers->has('Authorization')
                ? ['WWW-Authenticate' => 'Basic realm="introspection"'] : []);
        }

        $api = config('auth-manager.api_catalog.apis')[$credential['api']] ?? null;
        if (! is_array($api) || ! $api['enabled'] || ($api['legacy'] ?? false)) {
            return response()->json(['error' => 'temporarily_unavailable'], 503, [...self::HEADERS, 'Retry-After' => '60']);
        }
        $budget = 'api-introspection:'.hash('sha256', config('auth-manager.issuer')).':'.$credential['client_id'];
        if (! RateLimiter::attempt($budget, (int) config('auth-manager.api_introspection.per_minute', 600), static fn (): bool => true, 60)) {
            return $this->busy(RateLimiter::availableIn($budget));
        }

        $token = $request->request->get('token');
        if (! is_string($token) || $token === '') {
            return $this->error('invalid_request', 400);
        }
        $claims = $introspection->active($credential['api'], $api, $token);
        if ($claims === null) {
            return response()->json(['active' => false], 200, self::HEADERS);
        }

        return response()->json([
            'active' => true, 'token_type' => 'Bearer',
            ...array_intersect_key($claims, array_flip(self::RESPONSE_CLAIMS)),
            'resource' => $claims['aud'],
        ], 200, self::HEADERS);
    }

    private function busy(int $seconds): JsonResponse
    {
        return response()->json(['error' => 'slow_down'], 429, [...self::HEADERS, 'Retry-After' => (string) max(1, $seconds)]);
    }

    private function error(string $error, int $status, array $headers = []): JsonResponse
    {
        return response()->json(compact('error'), $status, [...self::HEADERS, ...$headers]);
    }
}
