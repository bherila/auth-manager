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
        if ($requested !== null && $request->hasSession()) {
            $request->session()->put(Locales::REQUESTED, $requested);
        }
        app()->setLocale(Locales::for($request));

        return $next($request);
    }
}
