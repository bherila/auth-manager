<?php

namespace BWH\AuthManager\Services\DirectoryCopy;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\EmailDomains;
use BWH\AuthManager\Services\Federation\EmergencyAccessGuard;
use BWH\AuthManager\Services\Federation\FederationLimits;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use InvalidArgumentException;

/** Only durable configuration and evidence cross installations. A test sign-in or renewal never does. */
final class FederationArchive
{
    public const COLUMNS = [
        'identity_providers' => ['id', 'key', 'display_name', 'type', 'issuer', 'client_id', 'client_secret_reference', 'enabled', 'callback_issuer_policy', 'created_at', 'updated_at'],
        'sign_in_rules' => ['id', 'identity_provider_id', 'enabled', 'mode', 'upstream_prompt', 'fallback_mode', 'fallback_methods', 'refresh_window_days', 'created_at', 'updated_at'],
        'sign_in_rule_domains' => ['id', 'sign_in_rule_id', 'domain', 'alias'],
        'linked_identities' => ['id', 'user_id', 'former_user_id', 'identity_provider_id', 'issuer', 'upstream_subject', 'linked_by', 'linked_at', 'last_authenticated_at', 'verification_source', 'verified_email', 'retired_at', 'retired_reason', 'created_at', 'updated_at'],
        'emergency_access_designations' => ['id', 'user_id', 'designated_by', 'designated_at', 'created_at', 'updated_at'],
    ];

    public function __construct(private readonly FederationLimits $limits) {}

    /** @param array<string, list<array<string, string|null>>> $tables */
    public function validate(array $tables): void
    {
        $providers = $issuers = $keys = [];
        foreach ($tables['identity_providers'] as $provider) {
            $issuer = (string) $provider['issuer'];
            $key = (string) $provider['key'];
            if (isset($issuers[$issuer]) || isset($keys[$key]) || ! preg_match(IdentityProvider::KEY_PATTERN, $key)
                || ! in_array($provider['type'], IdentityProvider::TYPES, true)
                || ! in_array($provider['callback_issuer_policy'], IdentityProvider::CALLBACK_ISSUER_POLICIES, true)
                || ! in_array($provider['enabled'], ['0', '1'], true)
                || $this->limits->issuerRefusal($issuer) !== null
                || $this->limits->secretReferenceRefusal($provider['client_secret_reference']) !== null) {
                throw new InvalidArgumentException('Directory archive has a repeated or unsupported identity provider. Check the issuer allowlist and secret references.');
            }
            $providers[$provider['id']] = $issuer;
            $issuers[$issuer] = $keys[$key] = true;
        }

        $users = array_column($tables['users'], null, 'id');
        $subjects = $linked = [];
        foreach ($tables['linked_identities'] as $link) {
            $issuer = (string) $link['issuer'];
            $subject = (string) $link['upstream_subject'];
            $provider = $link['identity_provider_id'];
            $account = $link['user_id'];
            // Retired pairs remain claimed even after the provider or account has been purged.
            if ($issuer === '' || isset($subjects[$issuer][$subject])
                || ! LinkedIdentities::validSubject(IdentityProvider::TYPE_AUTH_MANAGER, $subject)
                || ($provider !== null && $providers[$provider] !== $issuer)
                || ! in_array($link['linked_by'], [LinkedIdentity::LINKED_BY_SELF, LinkedIdentity::LINKED_BY_ADMIN], true)
                || ! in_array($link['verification_source'], [LinkedIdentity::VERIFIED_BY_ADMINISTRATOR, LinkedIdentity::VERIFIED_BY_UPSTREAM_SIGN_IN], true)) {
                throw new InvalidArgumentException('Directory archive has an invalid or repeated upstream identity.');
            }
            $subjects[$issuer][$subject] = true;
            if ($link['retired_at'] !== null) {
                if ($account !== null) {
                    throw new InvalidArgumentException('A retired identity cannot have a current account.');
                }

                continue;
            }
            if ($account === null || $users[$account]['deleted_at'] !== null || $provider === null
                || isset($linked[$account][$provider])) {
                throw new InvalidArgumentException('Directory archive has a missing account or provider, or multiple links to the same provider.');
            }
            $linked[$account][$provider] = true;
        }

        $localAdmin = false;
        $designated = [];
        foreach ($tables['emergency_access_designations'] as $designation) {
            $id = $designation['user_id'];
            if ($id === null || isset($designated[$id]) || isset($linked[$id])) {
                throw new InvalidArgumentException('Directory archive has an invalid emergency-access designation.');
            }
            $designated[$id] = true;
            $user = (new User)->setRawAttributes($users[$id]);
            if (! $user->hasRole('admin')) {
                throw new InvalidArgumentException('Emergency access requires a local administrator.');
            }
            $localAdmin = $localAdmin || EmergencyAccessGuard::eligible($user);
        }
        $this->rules($tables['sign_in_rules'], $tables['sign_in_rule_domains'], $localAdmin);
    }

    /**
     * @param  list<array<string, string|null>>  $rules
     * @param  list<array<string, string|null>>  $domains
     */
    private function rules(array $rules, array $domains, bool $localAdmin): void
    {
        $claimed = $primary = $counts = [];
        foreach ($domains as $row) {
            $domain = (string) $row['domain'];
            $id = $row['sign_in_rule_id'];
            if ($id === null || EmailDomains::normalizeDomain($domain) !== $domain || isset($claimed[$domain])
                || ! in_array($row['alias'], ['0', '1'], true) || ($row['alias'] === '0' && isset($primary[$id]))) {
                throw new InvalidArgumentException('Directory archive has an invalid or repeated sign-in domain.');
            }
            $claimed[$domain] = true;
            $counts[$id] = ($counts[$id] ?? 0) + 1;
            if ($row['alias'] === '0') {
                $primary[$id] = true;
            }
        }
        foreach ($rules as $rule) {
            $id = $rule['id'];
            $methods = json_decode($rule['fallback_methods'] ?? '[]');
            if ($rule['identity_provider_id'] === null || ! isset($primary[$id]) || $counts[$id] > SignInRule::MAX_DOMAINS
                || ! in_array($rule['enabled'], ['0', '1'], true)
                || ! in_array($rule['mode'], SignInRule::MODES, true)
                || ! in_array($rule['upstream_prompt'], SignInRule::UPSTREAM_PROMPTS, true)
                || ! in_array($rule['fallback_mode'], SignInRule::FALLBACK_MODES, true)
                || ! is_array($methods) || array_filter($methods, static fn (mixed $method): bool => ! in_array($method, SignInRule::FALLBACK_METHODS, true))
                || (($methods === []) !== ($rule['fallback_mode'] === SignInRule::FALLBACK_NEVER))
                || ! ctype_digit((string) $rule['refresh_window_days'])
                || (int) $rule['refresh_window_days'] < 1 || (int) $rule['refresh_window_days'] > SignInRule::REFRESH_WINDOW_MAX_DAYS) {
                throw new InvalidArgumentException('Directory archive has an invalid sign-in rule.');
            }
            if ($rule['mode'] === SignInRule::MODE_REQUIRED && (! $localAdmin || ! $this->limits->enabled()
                || ($rule['fallback_mode'] === SignInRule::FALLBACK_ALWAYS && $methods !== [SignInRule::FALLBACK_PASSKEY]))) {
                throw new InvalidArgumentException('A required rule needs federation enabled, local emergency access and a permitted fallback.');
            }
        }
    }
}
