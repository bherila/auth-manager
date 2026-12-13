<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\AuthManager\Services\Federation\FederationLimits;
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

        return $next($request);
    }
}
