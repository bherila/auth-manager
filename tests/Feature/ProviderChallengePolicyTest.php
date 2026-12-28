<?php

namespace Tests\Feature;

use BWH\AuthManager\Http\Middleware\ProviderChallengePolicy;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Symfony\Component\HttpFoundation\Response;
use Tests\TestCase;

final class ProviderChallengePolicyTest extends TestCase
{
    // The policy reads the challenge a token names before the package does.
    use RefreshDatabase;

    public function test_the_provider_disables_the_unused_resend_handler_before_validation(): void
    {
        $this->postJson('/api/auth/two-factor/resend')->assertNotFound();
    }

    public function test_the_verification_handler_is_exclusive_and_releases_on_completion(): void
    {
        $request = Request::create('/api/auth/two-factor/verify', 'POST', ['attempt_token' => 'synthetic-policy-test']);
        $route = app(Router::class)->getRoutes()->match($request);
        $this->assertContains(ProviderChallengePolicy::class, $route->gatherMiddleware());
        $request->setRouteResolver(fn () => $route);
        $policy = new ProviderChallengePolicy;
        $response = $policy->handle($request, function () use ($request, $policy): Response {
            $busy = $policy->handle($request, fn () => $this->fail('Overlapping work reached the handler.'));
            $this->assertSame(429, $busy->getStatusCode());

            return new Response('', 204);
        });
        $this->assertSame(204, $response->getStatusCode());
        $this->assertSame(204, $policy->handle($request, fn () => new Response('', 204))->getStatusCode());
    }
}
