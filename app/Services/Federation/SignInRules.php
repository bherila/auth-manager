<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\SignInRuleDomain;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;

/**
 * Administering sign-in rules and resolving the rule for an address (docs/federation.md, "Sign-in
 * rules"). Every change needs recent authentication and is audited with the names of the changed
 * fields. A domain is claimed by at most one rule: a conflict is refused at save, and the unique
 * index on `sign_in_rule_domains.domain` refuses whatever gets past that.
 */
final class SignInRules
{
    public function __construct(
        private readonly ProviderAdministrators $administrators,
        private readonly EmergencyAccessGuard $emergencyAccess,
        private readonly FederationAudit $audit,
    ) {}

    /**
     * The enabled rule an address is routed by, or null: always null while federation is off.
     * Routing only; it admits and authorizes nobody.
     */
    public function forEmail(string $email): ?SignInRule
    {
        if (! app(FederationLimits::class)->enabled()) {
            return null;
        }
        $domain = EmailDomains::domainOf($email);
        if ($domain === null) {
            return null;
        }
        $claim = SignInRuleDomain::query()->where('domain', $domain)->get()
            ->first(static fn (SignInRuleDomain $row): bool => $row->domain === $domain);
        $rule = $claim === null ? null : SignInRule::query()->with('provider')->find($claim->sign_in_rule_id);

        return $rule instanceof SignInRule && $rule->enabled ? $rule : null;
    }

    /**
     * @param  array{domain: string, aliases: list<string>, enabled: bool, mode: string, upstream_prompt: string, fallback_mode: string, fallback_methods: list<string>, refresh_window_days: int}  $attributes
     */
    public function create(Request $request, User $actor, IdentityProvider $provider, array $attributes): SignInRule
    {
        return DB::transaction(function () use ($request, $actor, $provider, $attributes): SignInRule {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request, recent: true);
            $claims = $this->claims($attributes['domain'], $attributes['aliases'], null);
            $settings = $this->settings($attributes);
            $this->assertPolicy($users, $settings, (int) $provider->getKey());
            $rule = new SignInRule;
            $rule->forceFill(['identity_provider_id' => $provider->getKey(), ...$settings])->save();
            $this->writeClaims($rule, $claims);
            $this->audit->rule($request, $actor, FederationAudit::EVENT_RULE_CREATED, $rule, $provider,
                ['identity_provider', 'domain', 'aliases', ...array_keys($settings)], array_keys($claims));

            return $rule->load('domains', 'provider');
        }, 3);
    }

    /**
     * @param  array<string, mixed>  $changes  any of create()'s attributes
     */
    public function update(Request $request, User $actor, SignInRule $rule, ?IdentityProvider $provider, array $changes): SignInRule
    {
        return DB::transaction(function () use ($request, $actor, $rule, $provider, $changes): SignInRule {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request, recent: true);
            $locked = SignInRule::query()->whereKey($rule->getKey())->lockForUpdate()->firstOrFail();
            $current = $locked->domains()->get();
            $own = $current->first(static fn (SignInRuleDomain $row): bool => ! $row->alias);
            $aliases = $current->filter(static fn (SignInRuleDomain $row): bool => $row->alias)->pluck('domain')->values()->all();
            $changed = [];

            $claims = $this->claims(
                (string) ($changes['domain'] ?? $own?->domain ?? ''),
                array_key_exists('aliases', $changes) ? $changes['aliases'] : $aliases,
                (int) $locked->getKey(),
            );
            if (array_key_first($claims) !== $own?->domain) {
                $changed[] = 'domain';
            }
            $newAliases = array_keys(array_filter($claims));
            sort($newAliases);
            $oldAliases = $aliases;
            sort($oldAliases);
            if ($newAliases !== $oldAliases) {
                $changed[] = 'aliases';
            }

            $settings = $this->settings([
                'enabled' => $changes['enabled'] ?? $locked->enabled,
                'mode' => $changes['mode'] ?? $locked->mode,
                'upstream_prompt' => $changes['upstream_prompt'] ?? $locked->upstream_prompt,
                'fallback_mode' => $changes['fallback_mode'] ?? $locked->fallback_mode,
                'fallback_methods' => $changes['fallback_methods'] ?? ($locked->fallback_methods ?? []),
                'refresh_window_days' => $changes['refresh_window_days'] ?? $locked->refresh_window_days,
            ]);
            $locked->forceFill($settings);
            if ($provider !== null) {
                $locked->identity_provider_id = (int) $provider->getKey();
            }
            $dirty = array_keys($locked->getDirty());
            $changed = [...array_map(static fn (string $field): string => $field === 'identity_provider_id' ? 'identity_provider' : $field, $dirty), ...$changed];
            if ($changed === []) {
                return $locked->load('domains', 'provider');
            }
            $this->assertPolicy($users, $settings, $locked->identity_provider_id,
                $locked->getOriginal('mode') !== SignInRule::MODE_REQUIRED || $locked->isDirty('identity_provider_id')
                || ($locked->enabled && $locked->isDirty('enabled')) || in_array('domain', $changed, true) || in_array('aliases', $changed, true));
            $locked->revision++;
            $locked->save();
            if (in_array('domain', $changed, true) || in_array('aliases', $changed, true)) {
                $this->writeClaims($locked, $claims);
            }
            $locked->load('domains', 'provider');
            $this->audit->rule($request, $actor, FederationAudit::EVENT_RULE_UPDATED, $locked, $locked->provider, $changed, array_keys($claims));

            return $locked;
        }, 3);
    }

    public function delete(Request $request, User $actor, SignInRule $rule): void
    {
        DB::transaction(function () use ($request, $actor, $rule): void {
            $this->administrators->actor($this->administrators->lockDirectory(), $actor, $request, recent: true);
            $locked = SignInRule::query()->with('provider')->whereKey($rule->getKey())->lockForUpdate()->firstOrFail();
            $domains = $locked->domains()->pluck('domain')->all();
            SignInRuleDomain::query()->where('sign_in_rule_id', $locked->getKey())->delete();
            $locked->delete();
            $this->audit->rule($request, $actor, FederationAudit::EVENT_RULE_DELETED, $locked, $locked->provider, [], $domains);
        }, 3);
    }

    /**
     * The normalized domains the rule would claim, refused when invalid or held by another rule.
     *
     * @param  list<string>  $aliases
     * @return array<string, bool>
     */
    private function claims(string $domain, array $aliases, ?int $own): array
    {
        try {
            $claims = DomainRouting::claims($domain, $aliases);
        } catch (InvalidArgumentException $invalid) {
            throw ValidationException::withMessages(['domain' => $invalid->getMessage()]);
        }
        if (count($claims) > SignInRule::MAX_DOMAINS) {
            throw ValidationException::withMessages(['aliases' => __('A rule may claim at most :count domains.', ['count' => SignInRule::MAX_DOMAINS])]);
        }
        $conflicts = DomainRouting::conflicts($claims, $this->table(array_keys($claims)), $own);
        if ($conflicts !== []) {
            throw ValidationException::withMessages(['domain' => __('Another sign-in rule already claims :domains.', ['domains' => implode(', ', $conflicts)])]);
        }

        return $claims;
    }

    /**
     * @param  list<string>  $domains
     * @return array<string, int> normalized domain => rule id, for the given domains
     */
    private function table(array $domains): array
    {
        $table = [];
        foreach (SignInRuleDomain::query()->whereIn('domain', $domains)->get() as $row) {
            $table[$row->domain] = (int) $row->sign_in_rule_id;
        }

        return $table;
    }

    /** @param array<string, bool> $claims */
    private function writeClaims(SignInRule $rule, array $claims): void
    {
        SignInRuleDomain::query()->where('sign_in_rule_id', $rule->getKey())->delete();
        try {
            foreach ($claims as $domain => $alias) {
                SignInRuleDomain::query()->create(['sign_in_rule_id' => $rule->getKey(), 'domain' => $domain, 'alias' => $alias]);
            }
        } catch (UniqueConstraintViolationException) {
            throw ValidationException::withMessages(['domain' => __('Another sign-in rule already claims one of these domains.')]);
        }
    }

    /**
     * @param  array<string, mixed>  $attributes
     * @return array{enabled: bool, mode: string, upstream_prompt: string, fallback_mode: string, fallback_methods: list<string>, refresh_window_days: int}
     */
    private function settings(array $attributes): array
    {
        $methods = array_values(array_unique(array_map('strval', (array) $attributes['fallback_methods'])));
        sort($methods);

        return [
            'enabled' => (bool) $attributes['enabled'],
            'mode' => (string) $attributes['mode'],
            'upstream_prompt' => (string) $attributes['upstream_prompt'],
            'fallback_mode' => (string) $attributes['fallback_mode'],
            'fallback_methods' => $methods,
            'refresh_window_days' => (int) $attributes['refresh_window_days'],
        ];
    }

    /**
     * @param  Collection<int, User>  $users
     * @param  array{enabled: bool, mode: string, upstream_prompt: string, fallback_mode: string, fallback_methods: list<string>, refresh_window_days: int}  $settings
     */
    private function assertPolicy(Collection $users, array $settings, int $providerId, bool $needsTest = true): void
    {
        if ($settings['refresh_window_days'] < 1 || $settings['refresh_window_days'] > SignInRule::REFRESH_WINDOW_MAX_DAYS) {
            throw ValidationException::withMessages(['refresh_window_days' => __('The refresh window is 1 to :max days.', ['max' => SignInRule::REFRESH_WINDOW_MAX_DAYS])]);
        }
        if ($settings['fallback_mode'] === SignInRule::FALLBACK_NEVER && $settings['fallback_methods'] !== []) {
            throw ValidationException::withMessages(['fallback_methods' => __('A rule without fallback lists no fallback methods.')]);
        }
        if ($settings['fallback_mode'] !== SignInRule::FALLBACK_NEVER && $settings['fallback_methods'] === []) {
            throw ValidationException::withMessages(['fallback_methods' => __('List the fallback methods this rule offers.')]);
        }
        if ($settings['mode'] !== SignInRule::MODE_REQUIRED) {
            return;
        }
        if ($settings['fallback_mode'] === SignInRule::FALLBACK_ALWAYS && $settings['fallback_methods'] !== [SignInRule::FALLBACK_PASSKEY]) {
            throw ValidationException::withMessages(['fallback_methods' => __('Under a required rule, an always-available fallback may list passkeys only.')]);
        }
        if ($this->emergencyAccess->localAdministrators($users)->isEmpty()) {
            throw ValidationException::withMessages(['mode' => __('A required rule needs at least one designated emergency-access administrator who can sign in locally.')]);
        }
        if ($needsTest) {
            $provider = IdentityProvider::query()->whereKey($providerId)->lockForUpdate()->firstOrFail();
            if (! $provider->tested_at || ! app(FederatedSignIn::class)->usable($provider)) {
                throw ValidationException::withMessages(['mode' => __('A required rule needs a successful test sign-in on this provider since its last change.')]);
            }
        }
    }
}
