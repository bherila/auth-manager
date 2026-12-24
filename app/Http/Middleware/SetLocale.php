<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\AuthManager\Support\Locales;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Chooses the language of a browser request (docs/localization.md). Only the web groups use it:
 * what an application's own API requests are answered with stays in the installation's language.
 */
final class SetLocale
{
    public function handle(Request $request, Closure $next): Response
    {
        $requested = Locales::firstOf($request->query('ui_locales'));
        if ($request->hasSession()) {
            if ($requested !== null) {
                $request->session()->put(Locales::REQUESTED, $requested);
            } elseif ($request->query->has('response_type')) {
                // Another authorization request, which asks for no language: the last one's was its own.
                $request->session()->forget(Locales::REQUESTED);
            }
        }
        app()->setLocale(Locales::for($request));

        return $next($request);
    }
}
