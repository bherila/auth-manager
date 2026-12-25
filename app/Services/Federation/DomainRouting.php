<?php

namespace BWH\AuthManager\Services\Federation;

use InvalidArgumentException;

/**
 * Which sign-in rule an address falls under, and what a rule may claim (docs/federation.md,
 * "Matching"). A rule claims whole domains and single addresses. Exact normalized match only: no
 * wildcard, no parent or subdomain match. No two rules may claim one entry, and a rule naming the
 * address itself wins over one naming its domain, so there is no other ordering.
 *
 * Pure: the routing table is passed in.
 */
final class DomainRouting
{
    /**
     * The entries that would match an address, the one that wins first: itself, then its domain.
     *
     * @return list<string>
     */
    public static function entriesFor(string $email): array
    {
        $domain = EmailDomains::domainOf($email);
        if ($domain === null) {
            return [];
        }
        $address = EmailDomains::normalizeEntry($email);

        return $address === null ? [$domain] : [$address, $domain];
    }

    /**
     * The entry an address is matched by, or null when it matches none.
     *
     * @param  list<string>  $entries  normalized domains and addresses
     */
    public static function match(string $email, array $entries): ?string
    {
        foreach (self::entriesFor($email) as $entry) {
            if (in_array($entry, $entries, true)) {
                return $entry;
            }
        }

        return null;
    }

    /**
     * What a rule claims, normalized, in the order given.
     *
     * @param  list<string>  $entries  domains and addresses
     * @return list<string>
     *
     * @throws InvalidArgumentException when there is none, or one is invalid or repeated
     */
    public static function claims(array $entries): array
    {
        $claims = [];
        foreach ($entries as $entry) {
            $normalized = EmailDomains::normalizeEntry($entry);
            if ($normalized === null) {
                throw new InvalidArgumentException(__('“:entry” is not a domain or an email address.', ['entry' => $entry]));
            }
            if (in_array($normalized, $claims, true)) {
                throw new InvalidArgumentException(__('The rule lists :entry more than once.', ['entry' => $normalized]));
            }
            $claims[] = $normalized;
        }
        if ($claims === []) {
            throw new InvalidArgumentException(__('Enter at least one domain or email address.'));
        }

        return $claims;
    }

    /**
     * The claimed entries another rule already holds.
     *
     * @param  list<string>  $claims  as {@see claims()} returns them
     * @param  array<string, int>  $table  normalized entry => rule id
     * @return list<string>
     */
    public static function conflicts(array $claims, array $table, ?int $ownRule = null): array
    {
        return array_values(array_filter(
            $claims,
            static fn (string $entry): bool => isset($table[$entry]) && $table[$entry] !== $ownRule,
        ));
    }
}
