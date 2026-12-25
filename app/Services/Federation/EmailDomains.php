<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\AuthManager\Models\AccessInvitation;

/**
 * Normalization of email domains for sign-in routing (docs/federation.md, "Matching").
 *
 * A domain is compared in one form only: lower case, without a trailing dot, internationalized
 * labels in punycode (UTS #46 non-transitional processing, as browsers do). Anything that does not
 * convert cleanly matches nothing. Matching is exact: a subdomain is a different domain.
 *
 * Pure: no configuration, database or clock.
 */
final class EmailDomains
{
    public const MAX_DOMAIN_LENGTH = 253;

    /** The normalized form of a domain, or null when it is not a valid DNS domain name. */
    public static function normalizeDomain(string $domain): ?string
    {
        $domain = trim($domain);
        if ($domain === '' || strlen($domain) > 1024 || preg_match('/[\s\x00-\x1F\x7F@\/\\\\:]/u', $domain) === 1) {
            return null;
        }
        if (preg_match('//u', $domain) !== 1) {
            return null; // not UTF-8
        }
        $info = [];
        $ascii = idn_to_ascii(
            $domain,
            IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_USE_STD3_RULES | IDNA_CHECK_BIDI | IDNA_CHECK_CONTEXTJ,
            INTL_IDNA_VARIANT_UTS46,
            $info,
        );
        if (! is_string($ascii) || ($info['errors'] ?? 0) !== 0) {
            return null;
        }
        // One trailing dot (the DNS root) is dropped after conversion, since a full-width or
        // ideographic full stop maps to '.'. Two are not a domain.
        $ascii = strtolower($ascii);
        $ascii = str_ends_with($ascii, '.') ? substr($ascii, 0, -1) : $ascii;

        return self::validAscii($ascii) ? $ascii : null;
    }

    /** The normalized domain of an email address, or null. Only the part after the last '@' counts. */
    public static function domainOf(string $email): ?string
    {
        $at = strrpos($email, '@');
        if ($at === false || $at === 0) {
            return null;
        }

        return self::normalizeDomain(substr($email, $at + 1));
    }

    /**
     * An address in the form two addresses are compared in: the local part trimmed and lower-cased
     * as {@see AccessInvitation::normalizeEmail()} does, the domain normalized.
     * Plus-addressing and dots in the local part are kept: `a+x@` is never `a@`.
     */
    public static function normalizeAddress(string $email): ?string
    {
        $email = trim($email);
        $at = strrpos($email, '@');
        if ($at === false || $at === 0) {
            return null;
        }
        $domain = self::normalizeDomain(substr($email, $at + 1));

        return $domain === null ? null : mb_strtolower(substr($email, 0, $at)).'@'.$domain;
    }

    /**
     * What a sign-in rule may name, normalized: a whole domain (`example.test` or `@example.test`) or
     * one exact address. Null when it is neither. An address is limited to the characters every mail
     * system agrees on, so that one address has one form.
     */
    public static function normalizeEntry(string $entry): ?string
    {
        $entry = trim($entry);
        $at = strrpos($entry, '@');
        if ($at === false || $at === 0) {
            return self::normalizeDomain($at === 0 ? substr($entry, 1) : $entry);
        }
        $address = self::normalizeAddress($entry);

        return $address !== null && strlen($address) <= self::MAX_DOMAIN_LENGTH
            && preg_match('/\A[a-z0-9.!#$%&\'*+\/=?^_`{|}~-]{1,64}@[^@]+\z/', $address) === 1 ? $address : null;
    }

    private static function validAscii(string $domain): bool
    {
        if ($domain === '' || strlen($domain) > self::MAX_DOMAIN_LENGTH) {
            return false;
        }
        $labels = explode('.', $domain);
        if (count($labels) < 2 || preg_match('/[a-z]/', (string) end($labels)) !== 1) {
            return false;
        }
        foreach ($labels as $label) {
            if (preg_match('/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/', $label) !== 1) {
                return false;
            }
        }

        return true;
    }
}
