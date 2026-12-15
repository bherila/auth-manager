<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** Keep concurrent Passport consent pages bound to their own account, client and audience. */
final class PreserveOAuthConsent
{
    private const KEY = 'auth_manager.federation.consents';

    public function handle(Request $request, Closure $next): Response
    {
        if (! config('auth-manager.federation.enabled')) {
            return $next($request);
        }

        $session = $request->session();
        $subject = (string) $request->user()?->getAuthIdentifier();
        $consents = $session->get(self::KEY, []);

        if ($request->isMethod('GET')) {
            $previous = $session->get('authToken');
            $response = $next($request);
            $token = $session->get('authToken');
            $authorization = $session->get('authRequest');
            if (is_string($token) && $token !== $previous && is_string($authorization)) {
                $consents[hash('sha256', $token)] = [
                    'token' => $token,
                    'request' => $authorization,
                    'subject' => $subject,
                    'client' => $request->query('client_id'),
                    'resource' => $request->attributes->get(OAuthResourceIndicator::REQUEST_ATTRIBUTE),
                ];
                $session->put(self::KEY, array_slice($consents, -10, null, true));
            }

            return $response;
        }

        $token = $request->input('auth_token');
        abort_unless(is_string($token), 403);
        $key = hash('sha256', $token);
        $pending = $consents[$key] ?? null;
        abort_unless($pending !== null && $pending['subject'] === $subject && hash_equals($pending['token'], $token), 403);
        abort_if($request->has('client_id') && $request->input('client_id') !== $pending['client'], 403);
        unset($consents[$key]);
        $session->put(self::KEY, $consents);

        // Passport still performs its own single-use approval token check. The resource
        // middleware may have forgotten an older page's audience when the next one opened.
        $session->put(['authToken' => $pending['token'], 'authRequest' => $pending['request']]);
        $request->merge(['client_id' => $pending['client']]);
        if ($pending['resource'] !== null) {
            $request->attributes->set(OAuthResourceIndicator::REQUEST_ATTRIBUTE, $pending['resource']);
        } else {
            $request->attributes->remove(OAuthResourceIndicator::REQUEST_ATTRIBUTE);
        }

        return $next($request);
    }
}
