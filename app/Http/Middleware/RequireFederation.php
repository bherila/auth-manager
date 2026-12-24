<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\AuthManager\Services\Federation\FederationLimits;
use BWH\AuthManager\Services\RecoveryHighWater;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** Federation routes answer 404 unless deployment configuration enables federation (docs/federation.md). */
class RequireFederation
{
    public function __construct(private readonly FederationLimits $limits) {}

    public function handle(Request $request, Closure $next): Response
    {
        abort_unless($this->limits->enabled(), 404);

        // Check before a sign-in can append new events to a restored audit log.
        if ($request->routeIs('*login.continue', '*login.federation.start', '*login.federation.callback')) {
            abort_unless(app(RecoveryHighWater::class)->current(), 503, __('Directory recovery is required.'), ['Retry-After' => '60']);
        }

        return $next($request);
    }
}
