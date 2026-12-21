<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

/**
 * What dynamic registrations of one client have in common (docs/api-authorization.md, section 3):
 * its software_id, or its name without one, its redirect URIs and how it authenticates.
 *
 * Every part is what the client said about itself, so a fingerprint groups registrations and
 * proves nothing about who made them.
 */
final class ClientFingerprint
{
    private const PATTERN = '/\A[0-9a-f]{64}\z/';

    /** Every dynamic registration is public, whatever method it asked for. */
    private const AUTH_METHOD = 'none';

    /** @param  list<string>  $redirectUris */
    public static function of(?string $softwareId, string $name, array $redirectUris): string
    {
        $redirects = array_values(array_unique(array_map(self::withoutLoopbackPort(...), $redirectUris)));
        sort($redirects, SORT_STRING);

        return hash('sha256', json_encode([
            $softwareId !== null ? ['software_id', $softwareId] : ['client_name', self::normalizedName($name)],
            $redirects, self::AUTH_METHOD,
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE));
    }

    /** The software_id a registration sent, or null when it sent none this instance can store. */
    public static function softwareId(mixed $value): ?string
    {
        $value = is_string($value) ? trim($value) : '';

        return $value !== '' && mb_strlen($value) <= 255 && preg_match('/\A[^\p{C}]+\z/u', $value) === 1 ? $value : null;
    }

    /** A native client listens on any loopback port (RFC 8252, section 7.3). */
    public static function withoutLoopbackPort(string $uri): string
    {
        return (string) preg_replace('~\Ahttp://(127\.0\.0\.1|\[::1\]):\d+(?=[/?]|\z)~', 'http://$1', $uri);
    }

    /** Whether the deployment refuses new registrations with this fingerprint. */
    public static function denied(string $fingerprint): bool
    {
        return in_array($fingerprint, self::denylist(), true);
    }

    /**
     * The well-formed entries of AUTH_MANAGER_API_DENIED_CLIENTS. Others are ignored, and
     * counted for the administrators' page: a typing error must not stop the instance.
     *
     * @return list<string>
     */
    public static function denylist(): array
    {
        return array_values(array_filter(self::configured(), static fn (string $entry): bool => preg_match(self::PATTERN, $entry) === 1));
    }

    public static function ignoredEntries(): int
    {
        return count(self::configured()) - count(self::denylist());
    }

    /** @return list<string> */
    private static function configured(): array
    {
        $value = config('auth-manager.api_denied_clients');
        $entries = array_map(static fn (string $entry): string => strtolower(trim($entry)), explode(',', is_string($value) ? $value : ''));

        return array_values(array_unique(array_filter($entries, static fn (string $entry): bool => $entry !== '')));
    }

    private static function normalizedName(string $name): string
    {
        return mb_strtolower(trim((string) preg_replace('/\s+/u', ' ', $name)));
    }
}
