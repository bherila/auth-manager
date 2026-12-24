<?php

namespace BWH\AuthManager\Services\Federation;

use InvalidArgumentException;

/**
 * Which sign-in rule an address falls under, and which domains a rule may claim
 * (docs/federation.md, "Domain matching"). Exact normalized match only: no wildcard, no parent or
 * subdomain match, no ordering. A subdomain is routed only when a rule lists it as an alias, and
 * no two rules may claim one domain, so at most one rule ever matches.
 *
 * Pure: the routing table is passed in.
 */
final class DomainRouting
{
    /**
     * The rule an address is routed by, or null when it matches none.
     *
     * @param  array<string, int>  $table  normalized domain => rule id
     */
    public static function resolve(string $email, array $table): ?int
    {
        $domain = EmailDomains::domainOf($email);

        return $domain === null ? null : ($table[$domain] ?? null);
    }

    /**
     * The domains a rule claims, normalized: its own first, then its aliases.
     *
     * @param  list<string>  $aliases
     * @return array<string, bool> normalized domain => whether it is an alias
     *
     * @throws InvalidArgumentException when a domain is invalid or claimed twice by the rule itself
     */
    public static function claims(string $domain, array $aliases): array
    {
        $own = EmailDomains::normalizeDomain($domain);
        if ($own === null) {
            throw new InvalidArgumentException(__('The domain must be a valid domain name.'));
        }
        $claims = [$own => false];
        foreach ($aliases as $alias) {
            $normalized = EmailDomains::normalizeDomain($alias);
            if ($normalized === null) {
                throw new InvalidArgumentException(__('Every alias must be a valid domain name.'));
            }
            if (array_key_exists($normalized, $claims)) {
                throw new InvalidArgumentException(__('The rule lists :domain more than once.', ['domain' => $normalized]));
            }
            $claims[$normalized] = true;
        }

        return $claims;
    }

    /**
     * The claimed domains another rule already holds.
     *
     * @param  array<string, bool>|list<string>  $claimed  normalized domains (keys of claims(), or a list)
     * @param  array<string, int>  $table  normalized domain => rule id
     * @return list<string>
     */
    public static function conflicts(array $claimed, array $table, ?int $ownRule = null): array
    {
        $domains = array_is_list($claimed) ? $claimed : array_keys($claimed);

        return array_values(array_filter(
            $domains,
            static fn (string $domain): bool => isset($table[$domain]) && $table[$domain] !== $ownRule,
        ));
    }
}
