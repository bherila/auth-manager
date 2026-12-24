<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Support\AuthManagerProfile;
use BWH\AuthManager\Support\Mount;
use Illuminate\Contracts\Encryption\DecryptException;
use InvalidArgumentException;

/**
 * The deployment limits on identity federation (docs/federation.md, "Deployment limits"): whether
 * it is enabled at all, which issuers an upstream may have, and which client secrets exist. They
 * come from deployment configuration (`auth-manager.federation`) and the administrator screens
 * cannot exceed them. Read on every call, so each instance and each test answers for itself.
 */
final class FederationLimits
{
    public const SECRET_REFERENCE_PATTERN = '/\A[a-z][a-z0-9-]{0,62}\z/';

    public function enabled(): bool
    {
        return config('auth-manager.federation.enabled') === true;
    }

    /** @return list<string> */
    public function allowedIssuers(): array
    {
        $issuers = config('auth-manager.federation.allowed_issuers', []);

        return is_array($issuers) ? array_values(array_filter($issuers, 'is_string')) : [];
    }

    /** Embedded, issuers come only from the deployment allowlist: an empty list permits none. */
    public function allowlistRequired(): bool
    {
        return Mount::embedded();
    }

    /** This provider's own issuer. */
    public function localIssuer(): string
    {
        return (string) config('auth-manager.issuer');
    }

    /** Whether an issuer is this provider's own, however it is written. */
    public function isLocal(string $issuer): bool
    {
        return self::comparable($issuer) === self::comparable($this->localIssuer());
    }

    /** Why an upstream issuer is refused, or null when it is permitted. */
    public function issuerRefusal(string $issuer): ?string
    {
        try {
            AuthManagerProfile::validatedAbsoluteUrl($issuer, 'The issuer');
        } catch (InvalidArgumentException) {
            return __('The issuer must be an absolute HTTPS URL without credentials, query or fragment.');
        }
        if (str_ends_with($issuer, '/') || strlen($issuer) > 255) {
            return __('The issuer must be given exactly, without a trailing slash, in at most 255 characters.');
        }
        if ($this->isLocal($issuer)) {
            return __('The issuer is this provider\'s own: an upstream cannot be this instance.');
        }
        $allowed = $this->allowedIssuers();
        if (($allowed !== [] || $this->allowlistRequired()) && ! in_array($issuer, $allowed, true)) {
            return __('The issuer is not in this deployment\'s permitted issuers (AUTH_MANAGER_FEDERATION_ISSUERS).');
        }

        return null;
    }

    /** @return list<string> the secret references deployment configuration declares */
    public function secretReferences(): array
    {
        $secrets = config('auth-manager.federation.client_secrets', []);

        return is_array($secrets) ? array_values(array_filter(array_keys($secrets), 'is_string')) : [];
    }

    /** Why a secret reference is refused, or null when it names a declared secret (or is null). */
    public function secretReferenceRefusal(?string $reference): ?string
    {
        if ($reference === null) {
            return null;
        }
        if (preg_match(self::SECRET_REFERENCE_PATTERN, $reference) !== 1 || ! in_array($reference, $this->secretReferences(), true)) {
            return __('The client secret must be a reference declared in deployment configuration (AUTH_MANAGER_FEDERATION_SECRET_REFERENCES).');
        }

        return null;
    }

    /**
     * The secret a reference names, from deployment configuration only: never an arbitrary
     * environment variable, file or application key.
     */
    public function resolveSecret(string $reference): ?string
    {
        if ($this->secretReferenceRefusal($reference) !== null) {
            return null;
        }
        $value = config('auth-manager.federation.client_secrets')[$reference] ?? null;

        return is_string($value) && $value !== '' ? $value : null;
    }

    /**
     * The secret a provider signs in with: what its reference names, or else the one the other
     * instance handed over when they were connected. A stored secret this application key cannot
     * read counts as none.
     */
    public function clientSecret(IdentityProvider $provider): ?string
    {
        if ($provider->client_secret_reference !== null) {
            return $this->resolveSecret($provider->client_secret_reference);
        }
        try {
            $value = $provider->client_secret;
        } catch (DecryptException) {
            return null;
        }

        return is_string($value) && $value !== '' ? $value : null;
    }

    /**
     * What the administrator screens show as locked by deployment configuration.
     *
     * @return array{enabled: bool, allowed_issuers: list<string>, issuer_allowlist_required: bool, secret_references: list<string>, local_issuer: string}
     */
    public function payload(): array
    {
        return [
            'enabled' => $this->enabled(),
            'allowed_issuers' => $this->allowedIssuers(),
            'issuer_allowlist_required' => $this->allowlistRequired(),
            'secret_references' => $this->secretReferences(),
            'local_issuer' => $this->localIssuer(),
        ];
    }

    /** Scheme and host are case-insensitive; a trailing slash changes nothing for loop detection. */
    private static function comparable(string $issuer): string
    {
        $parts = parse_url($issuer);
        if (! is_array($parts) || ! isset($parts['scheme'], $parts['host'])) {
            return rtrim($issuer, '/');
        }
        $scheme = strtolower($parts['scheme']);
        $default = ['https' => 443, 'http' => 80][$scheme] ?? null;
        $port = isset($parts['port']) && $parts['port'] !== $default ? ':'.$parts['port'] : '';

        return $scheme.'://'.strtolower($parts['host']).$port.rtrim((string) ($parts['path'] ?? ''), '/');
    }
}
