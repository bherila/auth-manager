<?php

namespace Tests\Feature;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Routing\Middleware\ThrottleRequests;
use Illuminate\Routing\Route as RoutingRoute;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Route;
use Tests\TestCase;

/**
 * Every route's resolved middleware, checked for three mistakes:
 *
 * 1. A route that accepts a write and has no throttle.
 * 2. A numeric throttle without its third argument (`throttle:10,1`). Laravel counts those by
 *    caller alone, so every route using one spends the same budget and the smallest limit wins.
 *    Two different limits under one name share a counter in the same way.
 * 3. A throttle naming a limiter nobody registered, which fails on every request.
 *
 * It includes the routes auth-laravel and the framework register, and those only some
 * configurations serve. It sees middleware only: whether a limit suits what the route does is for
 * review to decide.
 */
final class RouteThrottleCensusTest extends TestCase
{
    /**
     * Routes that accept a write and have no throttle, by name or, unnamed, as "METHODS uri".
     *
     * @var array<string, string>
     */
    private const UNTHROTTLED = [
        'auth-manager.logout' => 'Ends only the caller\'s own session, and refusing it would leave them signed in.',
        'storage.local.upload' => 'Registered by the framework for the local disk, which takes no route middleware. It accepts only an upload address the application signed, and the application signs none.',
        // auth-laravel's own routes: a limit belongs in the package, so that every application gets it.
        'POST api/passkeys/auth/options' => 'Passkey sign-in. The limit is being added in auth-laravel.',
        'POST api/passkeys/auth' => 'Passkey sign-in. The limit is being added in auth-laravel.',
        'POST api/passkeys/register/options' => 'auth-laravel\'s. Needs an active signed-in person with a recent sign-in.',
        'POST api/passkeys/register' => 'auth-laravel\'s. Needs an active signed-in person with a recent sign-in.',
        'DELETE api/passkeys/{id}' => 'auth-laravel\'s. Needs an active signed-in person with a recent sign-in.',
        'bherila-auth.two-factor.confirm.submit' => 'auth-laravel\'s. Does nothing without the unguessable token from an emailed link.',
        'bherila-auth.two-factor.report.submit' => 'auth-laravel\'s. Does nothing without the unguessable token from an emailed link.',
    ];

    public function test_every_route_that_accepts_a_write_has_a_throttle(): void
    {
        $this->serveOptionalRoutes();

        $this->assertSame([], $this->census()['unthrottled'], 'Give these routes a throttle with a bucket of its own, or list them in UNTHROTTLED with the reason.');
    }

    public function test_every_numeric_throttle_names_its_own_bucket(): void
    {
        $this->serveOptionalRoutes();
        $census = $this->census();

        $this->assertSame([], $census['unnamed'], 'Add a unique third argument: throttle:10,1,auth-manager.<route>.');
        $this->assertSame([], $census['conflicting'], 'These buckets are counted against two different limits. Rename one of them.');
    }

    public function test_every_named_limiter_is_registered(): void
    {
        $this->serveOptionalRoutes();

        $this->assertSame([], $this->census()['unregistered']);
    }

    public function test_the_unthrottled_list_names_only_routes_that_exist(): void
    {
        $known = [];
        foreach (Route::getRoutes()->getRoutes() as $route) {
            array_push($known, $this->label($route), (string) $route->getName());
        }

        $this->assertSame([], array_values(array_diff(array_keys(self::UNTHROTTLED), $known)));
    }

    public function test_the_census_reports_each_mistake(): void
    {
        RateLimiter::for('census-registered', static fn (): Limit => Limit::perMinute(5));
        $routes = [
            'none' => [],
            'bare' => ['throttle'],
            'numeric' => ['throttle:5,1'],
            'class' => [ThrottleRequests::with(5, 1)],
            'unregistered' => ['throttle:census-unregistered'],
            'conflict-a' => ['throttle:5,1,census-conflict'],
            'conflict-b' => ['throttle:6,1,census-conflict'],
            'named' => ['throttle:census-registered'],
            'bucket' => ['throttle:5,1,census-bucket'],
        ];
        foreach ($routes as $uri => $middleware) {
            Route::post('census/'.$uri, static fn (): string => 'ok')->middleware($middleware);
        }
        Route::get('census/read', static fn (): string => 'ok');
        Route::match(['GET', 'POST'], 'census/both', static fn (): string => 'ok');

        $found = array_map(static fn (array $entries): array => array_values(array_filter($entries, static fn (string $entry): bool => str_contains($entry, 'census'))), $this->census());

        $this->assertSame(['POST census/none', 'GET|POST|HEAD census/both'], $found['unthrottled']);
        $this->assertSame(['POST census/bare', 'POST census/numeric', 'POST census/class'], $found['unnamed']);
        $this->assertSame(['POST census/unregistered'], $found['unregistered']);
        $this->assertSame(['census-conflict'], $found['conflicting']);
    }

    public function test_one_routes_requests_do_not_spend_anothers_budget(): void
    {
        $this->postJson('/api/mail-feedback/brevo')->assertHeader('X-RateLimit-Remaining', '119');
        $this->postJson('/api/mail-feedback/brevo')->assertHeader('X-RateLimit-Remaining', '118');
        $this->postJson('/api/mail-feedback/ses')->assertHeader('X-RateLimit-Remaining', '119');
    }

    /** Load the OAuth routes again as a deployment with every optional endpoint serves them. */
    private function serveOptionalRoutes(): void
    {
        config([
            'auth-manager.profile' => 'identity',
            'auth-manager.api_agents' => true,
            'auth-manager.oauth_server' => true,
            'auth-manager.dynamic_client_registration' => true,
            'auth-manager.introspection' => true,
        ]);
        Route::group([], base_path('routes/oauth.php'));

        $names = array_map(static fn (RoutingRoute $route): ?string => $route->getName(), Route::getRoutes()->getRoutes());
        foreach (['oauth.register', 'oauth.introspect', 'auth-manager.agents.token'] as $name) {
            $this->assertContains($name, $names);
        }
    }

    /** @return array{unthrottled: list<string>, unnamed: list<string>, unregistered: list<string>, conflicting: list<string>} */
    private function census(): array
    {
        $census = ['unthrottled' => [], 'unnamed' => [], 'unregistered' => [], 'conflicting' => []];
        $limits = [];

        foreach (Route::getRoutes()->getRoutes() as $route) {
            $throttles = $this->throttles($route);
            foreach ($throttles as $parameters) {
                if (count($parameters) === 1 && preg_match('/\A[\d|]+\z/', $parameters[0]) !== 1) {
                    if (RateLimiter::limiter($parameters[0]) === null) {
                        $census['unregistered'][] = $this->label($route);
                    }
                } elseif (($parameters[2] ?? '') === '') {
                    $census['unnamed'][] = $this->label($route);
                } else {
                    $limits[$parameters[2]][$parameters[0].','.$parameters[1]] = true;
                }
            }

            $writes = array_diff($route->methods(), ['GET', 'HEAD', 'OPTIONS']) !== [];
            if ($writes && $throttles === [] && ! isset(self::UNTHROTTLED[$this->label($route)]) && ! isset(self::UNTHROTTLED[(string) $route->getName()])) {
                $census['unthrottled'][] = $this->label($route);
            }
        }
        $census['conflicting'] = array_keys(array_filter($limits, static fn (array $shapes): bool => count($shapes) > 1));

        return $census;
    }

    /**
     * The parameters of each throttle the route runs, with groups and aliases resolved.
     *
     * @return list<list<string>>
     */
    private function throttles(RoutingRoute $route): array
    {
        $throttles = [];
        foreach (app('router')->gatherRouteMiddleware($route) as $middleware) {
            if (! is_string($middleware)) {
                continue;
            }
            [$class, $parameters] = array_pad(explode(':', $middleware, 2), 2, '');
            if (is_a($class, ThrottleRequests::class, true)) {
                $throttles[] = $parameters === '' ? [] : explode(',', $parameters);
            }
        }

        return $throttles;
    }

    private function label(RoutingRoute $route): string
    {
        return implode('|', $route->methods()).' '.$route->uri();
    }
}
