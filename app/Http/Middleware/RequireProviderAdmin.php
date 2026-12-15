<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class RequireProviderAdmin
{
    public function handle(Request $request, Closure $next): Response
    {
        abort_if(app(FederationPolicy::class)->websiteOnly($request), 403);

        $user = $request->user();

        abort_unless(
            $user instanceof User && $user->canLogin() && $user->hasRole('admin'),
            Response::HTTP_FORBIDDEN,
        );

        return $next($request);
    }
}
