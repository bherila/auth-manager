<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\SignInRuleDomain;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderTypes;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;

/**
 * Administering sign-in rules and resolving the rule for an address (docs/federation.md, "Sign-in
 * rules"). Every change needs recent authentication and is audited with the names of the changed
 * fields. A domain or address is claimed by at most one rule: a conflict is refused at save, and the unique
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
        return $this->match($email)['rule'] ?? null;
    }

    /**
     * {@see forEmail()}, with the entry that matched: the address itself or its domain.
     *
     * @return array{rule: SignInRule, entry: string}|null
     */
    public function match(string $email): ?array
    {
        if (! app(FederationLimits::class)->enabled()) {
            return null;
        }
        $table = $this->table(DomainRouting::entriesFor($email), SignInRule::query()->where('enabled', true));
        $entry = DomainRouting::match($email, array_keys($table));
        $rule = $entry === null ? null : SignInRule::query()->with('provider')->find($table[$entry]);

        return $rule instanceof SignInRule && $rule->enabled ? ['rule' => $rule, 'entry' => $entry] : null;
    }

    /**
     * Which of these addresses a required rule applies to, in one read. A display hint:
     * {@see FederationPolicy::required()} decides each protected action.
     *
     * @param  list<string>  $emails
     * @return list<string>
     */
    public function requiredAmong(array $emails): array
    {
        if ($emails === [] || ! app(FederationLimits::class)->enabled()) {
            return [];
        }
        $table = $this->table(
            array_values(array_unique(array_merge(...array_map(DomainRouting::entriesFor(...), $emails)))),
            SignInRule::query()->where('enabled', true),
        );
        $entries = array_keys($table);
        $required = SignInRule::query()->whereIn('id', array_unique(array_values($table)))->where('mode', SignInRule::MODE_REQUIRED)->pluck('id')->all();

        return array_values(array_filter($emails, static function (string $email) use ($table, $entries, $required): bool {
            $entry = DomainRouting::match($email, $entries);

            return $entry !== null && in_array($table[$entry], $required, true);
        }));
    }

    /**
     * @param  array{applies_to: list<string>, enabled: bool, mode: string, upstream_prompt: string, fallback_mode: string, fallback_methods: list<string>, refresh_window_days: int, automatic_linking: bool}  $attributes
     */
    public function create(Request $request, User $actor, IdentityProvider $provider, array $attributes): SignInRule
    {
        return DB::transaction(function () use ($request, $actor, $provider, $attributes): SignInRule {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request, recent: true);
            $claims = $this->claims($attributes['applies_to'], null);
            $settings = $this->settings($attributes);
            $this->assertPolicy($users, $settings, (int) $provider->getKey());
            $this->assertAutomaticLinking($settings['automatic_linking'], $settings['automatic_linking'], $provider);
            $rule = new SignInRule;
            $rule->forceFill(['identity_provider_id' => $provider->getKey(), ...$settings])->save();
            $this->writeClaims($rule, $claims);
            $this->audit->rule($request, $actor, FederationAudit::EVENT_RULE_CREATED, $rule, $provider,
                ['identity_provider', 'applies_to', ...array_keys($settings)], $claims);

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
            $current = $locked->appliesTo();
            $claims = $this->claims($changes['applies_to'] ?? $current, (int) $locked->getKey());
            // Their order means nothing, so changing it alone changes nothing.
            $claimsChanged = array_diff($claims, $current) !== [] || array_diff($current, $claims) !== [];

            $settings = $this->settings([
                'enabled' => $changes['enabled'] ?? $locked->enabled,
                'mode' => $changes['mode'] ?? $locked->mode,
                'upstream_prompt' => $changes['upstream_prompt'] ?? $locked->upstream_prompt,
                'fallback_mode' => $changes['fallback_mode'] ?? $locked->fallback_mode,
                'fallback_methods' => $changes['fallback_methods'] ?? ($locked->fallback_methods ?? []),
                'refresh_window_days' => $changes['refresh_window_days'] ?? $locked->refresh_window_days,
                'automatic_linking' => $changes['automatic_linking'] ?? $locked->automatic_linking,
            ]);
            $locked->forceFill($settings);
            if ($provider !== null) {
                $locked->identity_provider_id = (int) $provider->getKey();
            }
            $this->assertAutomaticLinking((bool) ($changes['automatic_linking'] ?? false), $settings['automatic_linking'],
                $provider ?? $locked->provider);
            $dirty = array_keys($locked->getDirty());
            $changed = [...array_map(static fn (string $field): string => $field === 'identity_provider_id' ? 'identity_provider' : $field, $dirty), ...($claimsChanged ? ['applies_to'] : [])];
            if ($changed === []) {
                return $locked->load('domains', 'provider');
            }
            $this->assertPolicy($users, $settings, $locked->identity_provider_id,
                $locked->getOriginal('mode') !== SignInRule::MODE_REQUIRED || $locked->isDirty('identity_provider_id')
                || ($locked->enabled && $locked->isDirty('enabled')) || $claimsChanged);
            $locked->revision++;
            $locked->save();
            if ($claimsChanged) {
                $this->writeClaims($locked, $claims);
            }
            $locked->load('domains', 'provider');
            $this->audit->rule($request, $actor, FederationAudit::EVENT_RULE_UPDATED, $locked, $locked->provider, $changed, $claims);

            return $locked;
        }, 3);
    }

    public function delete(Request $request, User $actor, SignInRule $rule): void
    {
        DB::transaction(function () use ($request, $actor, $rule): void {
            $this->administrators->actor($this->administrators->lockDirectory(), $actor, $request, recent: true);
            $locked = SignInRule::query()->with('provider')->whereKey($rule->getKey())->lockForUpdate()->firstOrFail();
            $claims = $locked->appliesTo();
            SignInRuleDomain::query()->where('sign_in_rule_id', $locked->getKey())->delete();
            $locked->delete();
            $this->audit->rule($request, $actor, FederationAudit::EVENT_RULE_DELETED, $locked, $locked->provider, [], $claims);
        }, 3);
    }

    /**
     * What the rule would claim, normalized: refused when invalid or held by another rule.
     *
     * @param  list<string>  $entries
     * @return list<string>
     */
    private function claims(array $entries, ?int $own): array
    {
        try {
            $claims = DomainRouting::claims($entries);
        } catch (InvalidArgumentException $invalid) {
            throw ValidationException::withMessages(['applies_to' => $invalid->getMessage()]);
        }
        if (count($claims) > SignInRule::MAX_ENTRIES) {
            throw ValidationException::withMessages(['applies_to' => __('A rule may list at most :count domains and addresses.', ['count' => SignInRule::MAX_ENTRIES])]);
        }
        $conflicts = DomainRouting::conflicts($claims, $this->table($claims), $own);
        if ($conflicts !== []) {
            throw ValidationException::withMessages(['applies_to' => __('Another sign-in rule already lists :entries.', ['entries' => implode(', ', $conflicts)])]);
        }

        return $claims;
    }

    /**
     * @param  list<string>  $entries  normalized domains and addresses
     * @param  Builder<SignInRule>|null  $among  only these rules
     * @return array<string, int> each entry a rule claims => that rule's id
     */
    private function table(array $entries, ?Builder $among = null): array
    {
        $table = [];
        $rows = $entries === [] ? [] : SignInRuleDomain::query()->whereIn('domain', $entries)
            ->when($among !== null, static fn (Builder $query) => $query->whereIn('sign_in_rule_id', $among?->select('id')))->get();
        foreach ($rows as $row) {
            $table[$row->domain] = (int) $row->sign_in_rule_id;
        }

        return $table;
    }

    /** @param list<string> $claims */
    private function writeClaims(SignInRule $rule, array $claims): void
    {
        SignInRuleDomain::query()->where('sign_in_rule_id', $rule->getKey())->delete();
        try {
            foreach ($claims as $index => $entry) {
                SignInRuleDomain::query()->create(['sign_in_rule_id' => $rule->getKey(), 'domain' => $entry, 'alias' => $index > 0]);
            }
        } catch (UniqueConstraintViolationException) {
            throw ValidationException::withMessages(['applies_to' => __('Another sign-in rule already lists one of these.')]);
        }
    }

    /**
     * @param  array<string, mixed>  $attributes
     * @return array{enabled: bool, mode: string, upstream_prompt: string, fallback_mode: string, fallback_methods: list<string>, refresh_window_days: int, automatic_linking: bool}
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
            'automatic_linking' => (bool) $attributes['automatic_linking'],
        ];
    }

    /**
     * Turning automatic linking on needs the deployment's permission and a provider of a type that
     * controls its addresses. Turning it off is always allowed.
     */
    private function assertAutomaticLinking(bool $requested, bool $enabled, ?IdentityProvider $provider): void
    {
        if ($requested && ! app(FederationLimits::class)->automaticLinkingAllowed()) {
            throw ValidationException::withMessages(['automatic_linking' => __('This deployment does not allow automatic linking (AUTH_MANAGER_FEDERATION_AUTOMATIC_LINKING).')]);
        }
        if ($enabled && app(ProviderTypes::class)->find((string) $provider?->type)?->linksAutomatically() !== true) {
            throw ValidationException::withMessages(['automatic_linking' => __('Automatic linking works only with Google Workspace.')]);
        }
    }

    /**
     * @param  Collection<int, User>  $users
     * @param  array{enabled: bool, mode: string, upstream_prompt: string, fallback_mode: string, fallback_methods: list<string>, refresh_window_days: int, automatic_linking: bool}  $settings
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
