<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\Auth\OAuth\OAuthClient;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\SignInRule;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

/**
 * The email-first sign-in page and the upstream sign-in flow (docs/federation.md, "Signing in").
 *
 * Three pieces of this browser's session, none of which names a provider before an address is
 * submitted:
 *
 * - the **route**: the address submitted on the first step and the rule it matched, if any;
 * - the **flows**: one entry per upstream sign-in started, keyed by a hash of its `state`, holding
 *   the provider, the rule and the page to return to (`url.intended` when the flow started), so two
 *   tabs keep their own pending authorization requests;
 * - the **pending link**: an upstream identity that signed in here but is linked to no account,
 *   kept for {@see PENDING_LINK_TTL} seconds so its owner can sign in locally and link it.
 *
 * The flow itself, its `state`, PKCE and browser binding belong to `auth-laravel`'s named-server
 * client ({@see OAuthClient::redirectForSignIn()}); nothing from the request reaches the upstream.
 */
final class FederatedSignIn
{
    public const string ROUTE_KEY = 'auth_manager.federation.route';

    public const string FLOWS_KEY = 'auth_manager.federation.flows';

    public const string PENDING_LINK_KEY = 'auth_manager.federation.pending_link';

    /** How long a submitted address stays routed without a sign-in. */
    public const int ROUTE_TTL = 900;

    /** How long an unlinked upstream sign-in can still be linked. */
    public const int PENDING_LINK_TTL = 600;

    /** The upstream sign-ins one browser can have pending, as auth-laravel's own default. */
    private const int MAX_FLOWS = 10;

    /** Requested from another Auth Manager instance: its identity contract and nothing else. */
    private const string UPSTREAM_SCOPE = 'identity:read';

    private const string UPSTREAM_IDENTITY_PATH = '/api/oauth/user';

    public function __construct(
        private readonly FederationLimits $limits,
        private readonly SignInRules $rules,
    ) {}

    /**
     * Whether `/login` starts with the address: federation is enabled and at least one rule is.
     * Otherwise the page is the one every installation without federation has.
     */
    public function routingActive(): bool
    {
        return $this->limits->enabled() && SignInRule::query()->where('enabled', true)->exists();
    }

    /**
     * Route a submitted address: remember it and the rule it matches. By domain only, so every
     * address in a domain, with or without an account, gets the same answer.
     */
    public function routeAddress(Request $request, string $email): ?SignInRule
    {
        $rule = $this->rules->forEmail($email);
        $request->session()->put(self::ROUTE_KEY, [
            'email' => $email,
            'rule_id' => $rule?->getKey(),
            'at' => now()->getTimestamp(),
        ]);

        return $rule;
    }

    /** @return array{email: string, rule_id: int|null, at: int}|null */
    public function route(Request $request): ?array
    {
        $route = $request->session()->get(self::ROUTE_KEY);
        if (! is_array($route) || ! is_string($route['email'] ?? null) || ! is_int($route['at'] ?? null)
            || ! (($route['rule_id'] ?? null) === null || is_int($route['rule_id']))
            || $route['at'] < now()->getTimestamp() - self::ROUTE_TTL) {
            $request->session()->forget(self::ROUTE_KEY);

            return null;
        }

        return ['email' => $route['email'], 'rule_id' => $route['rule_id'] ?? null, 'at' => $route['at']];
    }

    /**
     * The rule the routed address matches now, if it is still the rule it matched when submitted:
     * a rule changed or removed in between sends the person back to the first step.
     */
    public function routedRule(Request $request): ?SignInRule
    {
        $route = $this->route($request);
        if ($route === null || $route['rule_id'] === null) {
            return null;
        }
        $rule = $this->rules->forEmail($route['email']);

        return $rule instanceof SignInRule && (int) $rule->getKey() === $route['rule_id'] ? $rule : null;
    }

    /**
     * Whether a sign-in through this provider can start: enabled, its issuer still within the
     * deployment limits and its client secret still in deployment configuration.
     */
    public function usable(?IdentityProvider $provider): bool
    {
        return $provider instanceof IdentityProvider
            && $provider->enabled
            && $provider->type === IdentityProvider::TYPE_AUTH_MANAGER
            && $this->limits->issuerRefusal($provider->issuer) === null
            && $provider->client_secret_reference !== null
            && $this->limits->resolveSecret($provider->client_secret_reference) !== null;
    }

    /** Where the provider sends its authorization responses: one callback per provider. */
    public static function callbackUrl(IdentityProvider $provider): string
    {
        return route('auth-manager.login.federation.callback', ['provider' => $provider->key]);
    }

    /** The named-server client for a provider, from its stored settings and resolved secret. */
    public function client(IdentityProvider $provider): OAuthClient
    {
        abort_unless($this->usable($provider), 404);

        return app(OAuthClient::class)->forServerSettings($provider->key, [
            'provider' => $provider->key,
            'issuer' => $provider->issuer,
            'client_id' => $provider->client_id,
            'client_secret' => $this->limits->resolveSecret((string) $provider->client_secret_reference),
            'redirect_uri' => self::callbackUrl($provider),
            'scope' => self::UPSTREAM_SCOPE,
            'identity_path' => self::UPSTREAM_IDENTITY_PATH,
            'authorization_response_iss' => $provider->callback_issuer_policy,
        ]);
    }

    /**
     * Start an upstream sign-in for the routed rule and remember, for this flow alone, where to go
     * once it completes. The request's own query and body never reach the upstream.
     */
    public function start(Request $request, SignInRule $rule): RedirectResponse
    {
        $provider = $rule->provider;
        abort_unless($provider instanceof IdentityProvider, 404);
        $response = $this->client($provider)->redirectForSignIn($request);

        parse_str((string) parse_url($response->getTargetUrl(), PHP_URL_QUERY), $query);
        $state = $query['state'] ?? null;
        abort_unless(is_string($state) && $state !== '', 500);

        $intended = $request->session()->get('url.intended');
        $flows = $this->liveFlows($request);
        $flows[self::flowKey($state)] = [
            'provider_id' => (int) $provider->getKey(),
            'rule_id' => (int) $rule->getKey(),
            'intended' => is_string($intended) && $intended !== '' ? $intended : null,
            'at' => now()->getTimestamp(),
        ];
        // The oldest go first: auth-laravel refuses more starts than this anyway.
        $request->session()->put(self::FLOWS_KEY, array_slice($flows, -self::MAX_FLOWS, null, true));

        return $response;
    }

    /**
     * Take this browser's record of the flow a callback answers, by its `state`: once only, and
     * only for the provider whose callback it reached. Checked before the code is exchanged.
     *
     * @return array{provider_id: int, rule_id: int, intended: string|null, at: int}|null
     */
    public function pullFlow(Request $request, IdentityProvider $provider): ?array
    {
        $state = $request->query('state');
        if (! is_string($state) || $state === '') {
            return null;
        }
        $flows = $this->liveFlows($request);
        $key = self::flowKey($state);
        $flow = $flows[$key] ?? null;
        unset($flows[$key]);
        $request->session()->put(self::FLOWS_KEY, $flows);

        return is_array($flow) && $flow['provider_id'] === (int) $provider->getKey() ? $flow : null;
    }

    /**
     * Keep an upstream identity that signed in here but is linked to no account.
     *
     * @param  array{provider_id: int, issuer: string, subject: string, email: string, email_verified: bool, intended: string|null}  $identity
     */
    public function rememberPendingLink(Request $request, array $identity): void
    {
        $request->session()->put(self::PENDING_LINK_KEY, [...$identity, 'at' => now()->getTimestamp()]);
    }

    /** @return array{provider_id: int, issuer: string, subject: string, email: string, email_verified: bool, intended: string|null, at: int}|null */
    public function pendingLink(Request $request): ?array
    {
        $pending = $request->session()->get(self::PENDING_LINK_KEY);
        if (! is_array($pending) || ! is_int($pending['provider_id'] ?? null) || ! is_string($pending['issuer'] ?? null)
            || ! is_string($pending['subject'] ?? null) || ! is_string($pending['email'] ?? null)
            || ! is_bool($pending['email_verified'] ?? null) || ! is_int($pending['at'] ?? null)
            || $pending['at'] < now()->getTimestamp() - self::PENDING_LINK_TTL) {
            $request->session()->forget(self::PENDING_LINK_KEY);

            return null;
        }

        return [
            'provider_id' => $pending['provider_id'],
            'issuer' => $pending['issuer'],
            'subject' => $pending['subject'],
            'email' => $pending['email'],
            'email_verified' => $pending['email_verified'],
            'intended' => is_string($pending['intended'] ?? null) ? $pending['intended'] : null,
            'at' => $pending['at'],
        ];
    }

    public function forgetPendingLink(Request $request): void
    {
        $request->session()->forget(self::PENDING_LINK_KEY);
    }

    /** Forget the routed address once someone has signed in. */
    public function finish(Request $request): void
    {
        $request->session()->forget(self::ROUTE_KEY);
    }

    /**
     * Back to the first step ("Change email"): forget the address, every pending flow and any
     * pending link. A flow started before this can no longer complete here: its callback finds no
     * record ({@see pullFlow()}) and is refused before its code is exchanged.
     */
    public function reset(Request $request): void
    {
        $request->session()->forget([self::ROUTE_KEY, self::FLOWS_KEY, self::PENDING_LINK_KEY]);
        $request->session()->regenerate();
    }

    /** @return array<string, array{provider_id: int, rule_id: int, intended: string|null, at: int}> */
    private function liveFlows(Request $request): array
    {
        $flows = $request->session()->get(self::FLOWS_KEY);
        $oldest = now()->getTimestamp() - self::flowTtl();
        $live = [];
        foreach (is_array($flows) ? $flows : [] as $key => $flow) {
            if (is_string($key) && is_array($flow) && is_int($flow['provider_id'] ?? null) && is_int($flow['rule_id'] ?? null)
                && is_int($flow['at'] ?? null) && $flow['at'] >= $oldest
                && (($flow['intended'] ?? null) === null || is_string($flow['intended']))) {
                $live[$key] = [
                    'provider_id' => $flow['provider_id'],
                    'rule_id' => $flow['rule_id'],
                    'intended' => $flow['intended'] ?? null,
                    'at' => $flow['at'],
                ];
            }
        }

        return $live;
    }

    private static function flowTtl(): int
    {
        $ttl = config('bherila-auth.oauth_client.guest_flow_ttl', 600);

        return is_int($ttl) && $ttl > 0 ? $ttl : 600;
    }

    private static function flowKey(string $state): string
    {
        return hash('sha256', 'auth-manager:federation-flow:'.$state);
    }
}
