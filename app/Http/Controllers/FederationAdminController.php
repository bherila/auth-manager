<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\SignInRuleDomain;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Federation\FederationLimits;
use BWH\AuthManager\Services\Federation\IdentityProviders;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderField;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderTypes;
use BWH\AuthManager\Services\Federation\SignInRules;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;

/**
 * Identity providers and sign-in rules for provider administrators (docs/federation.md). Reads
 * always answer, so the screens can show the configuration read-only; writes answer 404 while
 * federation is off (the route group's RequireFederation) and need recent authentication.
 */
final class FederationAdminController extends Controller
{
    public function __construct(
        private readonly FederationLimits $limits,
        private readonly IdentityProviders $providers,
        private readonly SignInRules $rules,
        private readonly ProviderTypes $types,
    ) {}

    public function page(): Response
    {
        return response()->view('admin.federation', $this->configuration())->header('Cache-Control', 'private, no-store');
    }

    public function index(): JsonResponse
    {
        return response()->json($this->configuration())->header('Cache-Control', 'private, no-store');
    }

    /** @return array<string, mixed> */
    private function configuration(): array
    {
        return [
            'deployment' => [
                ...$this->limits->payload(),
                'automatic_linking' => false,
                'website_recovery' => (bool) config('auth-manager.federation.website_recovery', false),
                'code_only' => (bool) config('auth-manager.sign_in.code_only'),
            ],
            'provider_types' => $this->types->payload(),
            // Where a provider's callback will be, with `{key}` for the key it is given.
            'redirect_uri_template' => FederatedSignIn::callbackTemplate(),
            'providers' => IdentityProvider::query()->orderBy('key')->get()
                ->map(fn (IdentityProvider $provider): array => $this->providerPayload($provider))->values(),
            'rules' => SignInRule::query()->with(['provider', 'domains'])->orderBy('id')->get()
                ->map(fn (SignInRule $rule): array => $this->rulePayload($rule))->values(),
        ];
    }

    public function storeProvider(Request $request): JsonResponse
    {
        $input = $request->validate([
            'key' => ['required', 'string', 'max:64', 'regex:'.IdentityProvider::KEY_PATTERN],
            'display_name' => ['required', 'string', 'max:120'],
            'type' => ['required', 'string', Rule::in($this->types->keys())],
            // Which names and values are allowed is the type's to say (ProviderTypes::settings()).
            'type_settings' => ['sometimes', 'nullable', 'array', 'max:20'],
            // Required unless the type fixes them (IdentityProviders::create()).
            'issuer' => ['sometimes', 'nullable', 'string', 'max:255'],
            'client_id' => ['required', 'string', 'max:191'],
            'client_secret_reference' => ['present', 'nullable', 'string', 'max:64'],
            'enabled' => ['required', 'boolean'],
            'callback_issuer_policy' => ['sometimes', 'nullable', 'string', Rule::in(IdentityProvider::CALLBACK_ISSUER_POLICIES)],
        ]);
        $provider = $this->providers->create($request, $this->actor($request), [
            'key' => $input['key'],
            'display_name' => $input['display_name'],
            'type' => $input['type'],
            'issuer' => $input['issuer'] ?? null,
            'client_id' => $input['client_id'],
            'client_secret_reference' => $input['client_secret_reference'],
            'enabled' => (bool) $input['enabled'],
            'callback_issuer_policy' => $input['callback_issuer_policy'] ?? null,
            'type_settings' => $input['type_settings'] ?? null,
        ]);

        return response()->json(['provider' => $this->providerPayload($provider)], 201);
    }

    public function updateProvider(Request $request, IdentityProvider $provider): JsonResponse
    {
        $input = $request->validate([
            'key' => ['prohibited'],
            'type' => ['prohibited'],
            'type_settings' => ['sometimes', 'nullable', 'array', 'max:20'],
            'display_name' => ['sometimes', 'string', 'max:120'],
            'issuer' => ['sometimes', 'string', 'max:255'],
            'client_id' => ['sometimes', 'string', 'max:191'],
            'client_secret_reference' => ['sometimes', 'nullable', 'string', 'max:64'],
            'enabled' => ['sometimes', 'boolean'],
            'callback_issuer_policy' => ['sometimes', 'string', Rule::in(IdentityProvider::CALLBACK_ISSUER_POLICIES)],
        ]);
        if (array_key_exists('enabled', $input)) {
            $input['enabled'] = (bool) $input['enabled'];
        }
        $updated = $this->providers->update($request, $this->actor($request), $provider, $input);

        return response()->json(['provider' => $this->providerPayload($updated)]);
    }

    public function destroyProvider(Request $request, IdentityProvider $provider): Response
    {
        $this->providers->delete($request, $this->actor($request), $provider);

        return response()->noContent();
    }

    public function storeRule(Request $request): JsonResponse
    {
        $input = $request->validate([
            'provider' => ['required', 'string', 'max:64'],
            ...self::ruleRules(required: true),
        ]);
        $rule = $this->rules->create($request, $this->actor($request), $this->provider($input['provider']), self::newRule($input));

        return response()->json(['rule' => $this->rulePayload($rule)], 201);
    }

    public function updateRule(Request $request, SignInRule $rule): JsonResponse
    {
        $input = $request->validate([
            'provider' => ['sometimes', 'string', 'max:64'],
            ...self::ruleRules(required: false),
        ]);
        $provider = array_key_exists('provider', $input) ? $this->provider($input['provider']) : null;
        unset($input['provider']);
        $updated = $this->rules->update($request, $this->actor($request), $rule, $provider, $input);

        return response()->json(['rule' => $this->rulePayload($updated)]);
    }

    public function destroyRule(Request $request, SignInRule $rule): Response
    {
        $this->rules->delete($request, $this->actor($request), $rule);

        return response()->noContent();
    }

    /**
     * A new rule's attributes from input {@see ruleRules()} accepted.
     *
     * @param  array<string, mixed>  $input
     * @return array{domain: string, aliases: list<string>, enabled: bool, mode: string, upstream_prompt: string, fallback_mode: string, fallback_methods: list<string>, refresh_window_days: int}
     */
    public static function newRule(array $input): array
    {
        return [
            'domain' => $input['domain'],
            'aliases' => array_values($input['aliases'] ?? []),
            'enabled' => (bool) $input['enabled'],
            'mode' => $input['mode'],
            'upstream_prompt' => $input['upstream_prompt'],
            'fallback_mode' => $input['fallback_mode'],
            'fallback_methods' => array_values($input['fallback_methods'] ?? []),
            'refresh_window_days' => (int) ($input['refresh_window_days'] ?? SignInRule::REFRESH_WINDOW_DEFAULT_DAYS),
        ];
    }

    /** @return array<string, list<mixed>> */
    public static function ruleRules(bool $required): array
    {
        $presence = $required ? 'required' : 'sometimes';

        return [
            'domain' => [$presence, 'string', 'max:253'],
            'aliases' => ['sometimes', 'array', 'max:'.(SignInRule::MAX_DOMAINS - 1)],
            'aliases.*' => ['string', 'max:253'],
            'enabled' => [$presence, 'boolean'],
            'mode' => [$presence, 'string', Rule::in(SignInRule::MODES)],
            'upstream_prompt' => [$presence, 'string', Rule::in(SignInRule::UPSTREAM_PROMPTS)],
            'fallback_mode' => [$presence, 'string', Rule::in(SignInRule::FALLBACK_MODES)],
            'fallback_methods' => ['sometimes', 'array', 'max:'.count(SignInRule::FALLBACK_METHODS)],
            'fallback_methods.*' => ['string', 'distinct', Rule::in(SignInRule::FALLBACK_METHODS)],
            'refresh_window_days' => ['sometimes', 'integer', 'min:1', 'max:'.SignInRule::REFRESH_WINDOW_MAX_DAYS],
            // Automatic linking is not part of this release (docs/federation.md): refused, not ignored.
            'automatic_linking' => ['prohibited'],
        ];
    }

    private function provider(string $key): IdentityProvider
    {
        $provider = IdentityProvider::query()->where('key', $key)->first();
        if (! $provider instanceof IdentityProvider || $provider->key !== $key) {
            throw ValidationException::withMessages(['provider' => __('No identity provider has this key.')]);
        }

        return $provider;
    }

    /** @return array<string, string> the stored settings the provider's type declares, in its order */
    private function typeSettings(IdentityProvider $provider): array
    {
        $names = array_map(static fn (ProviderField $field): string => $field->name, $this->types->find($provider->type)?->fields() ?? []);
        $stored = $provider->type_settings ?? [];

        return array_filter(array_combine($names, array_map(static fn (string $name): ?string => $stored[$name] ?? null, $names)),
            static fn (?string $value): bool => $value !== null);
    }

    /** @return array<string, mixed> Never the secret itself: only its reference and whether there is one. */
    private function providerPayload(IdentityProvider $provider): array
    {
        return [
            'key' => $provider->key,
            'display_name' => $provider->display_name,
            'type' => $provider->type,
            'type_settings' => (object) $this->typeSettings($provider),
            'issuer' => $provider->issuer,
            'client_id' => $provider->client_id,
            'client_secret_reference' => $provider->client_secret_reference,
            'client_secret_configured' => $this->limits->clientSecret($provider) !== null,
            // Handed over by the other instance when they were connected, rather than referenced.
            'client_secret_stored' => $provider->client_secret_reference === null && $provider->getRawOriginal('client_secret') !== null,
            'client_secret_expires_on' => $this->types->secretExpiresOn($provider),
            'enabled' => $provider->enabled,
            'callback_issuer_policy' => $provider->callback_issuer_policy,
            // Register this at the upstream as the client's redirect URI.
            'redirect_uri' => FederatedSignIn::callbackUrl($provider),
            'tested_at' => $provider->tested_at?->toISOString(),
            'disabled_at' => $provider->disabled_at?->toISOString(),
            'created_at' => $provider->created_at?->toISOString(),
            'updated_at' => $provider->updated_at?->toISOString(),
        ];
    }

    /** @return array<string, mixed> */
    private function rulePayload(SignInRule $rule): array
    {
        $domains = $rule->domains;
        $own = $domains->first(static fn (SignInRuleDomain $domain): bool => ! $domain->alias);

        return [
            'id' => (int) $rule->getKey(),
            'provider' => $rule->provider->key,
            'domain' => $own?->domain,
            'aliases' => $domains->filter(static fn (SignInRuleDomain $domain): bool => $domain->alias)->pluck('domain')->values()->all(),
            'enabled' => $rule->enabled,
            'mode' => $rule->mode,
            'upstream_prompt' => $rule->upstream_prompt,
            'fallback_mode' => $rule->fallback_mode,
            'fallback_methods' => $rule->fallback_methods ?? [],
            'refresh_window_days' => $rule->refresh_window_days,
            'created_at' => $rule->created_at?->toISOString(),
            'updated_at' => $rule->updated_at?->toISOString(),
        ];
    }

    private function actor(Request $request): User
    {
        /** @var User $actor */
        $actor = $request->user();

        return $actor;
    }
}
