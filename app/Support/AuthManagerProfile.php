<?php

namespace BWH\AuthManager\Support;

use InvalidArgumentException;

/** The two intentionally supported identity-provider deployments. */
enum AuthManagerProfile: string
{
    case Identity = 'identity';
    case ResourceServer = 'resource';

    /** Former name of the default profile, still accepted so existing deployments keep working. */
    public const LEGACY_IDENTITY_ALIAS = 'bherila';

    /** Resolve a configured profile name, treating the legacy alias as `identity`. */
    public static function fromName(mixed $name): ?self
    {
        if (! is_string($name)) {
            return null;
        }

        return self::tryFrom($name === self::LEGACY_IDENTITY_ALIAS ? self::Identity->value : $name);
    }

    public static function fromEnvironment(): self
    {
        $profile = env('AUTH_MANAGER_PROFILE', self::Identity->value);

        if (($resolved = self::fromName($profile)) === null) {
            throw new InvalidArgumentException(sprintf(
                'AUTH_MANAGER_PROFILE must be one of: %s (or the legacy alias bherila).',
                implode(', ', array_map(static fn (self $profile): string => $profile->value, self::cases())),
            ));
        }

        return $resolved;
    }

    /**
     * English here, translated where the consent page shows them.
     *
     * @i18n
     *
     * @return array<string, string>
     */
    public function scopes(): array
    {
        return match ($this) {
            self::Identity => ['identity:read' => 'Read your account identity'],
            self::ResourceServer => [
                // A resource deployment still signs people in to its relying applications,
                // so it needs the identity scope as well as the protected-resource ones.
                // Only the latter are resource-bound: a browser sign-in sends no RFC 8707
                // resource parameter, so requiring one here would make web login impossible.
                'identity:read' => 'Read your account identity',
                'mcp:use' => 'Use the protected MCP service',
                'offers:read' => 'Read protected offer data',
            ],
        };
    }

    /** @return list<string> */
    public function resourceRequiredScopes(): array
    {
        return $this === self::ResourceServer ? ['mcp:use', 'offers:read'] : [];
    }

    public function defaultIssuer(): ?string
    {
        return match ($this) {
            self::Identity => rtrim((string) env('APP_URL', 'https://id.bherila.net'), '/'),
            self::ResourceServer => null,
        };
    }

    public function defaultResource(): ?string
    {
        return match ($this) {
            self::Identity => rtrim((string) $this->defaultIssuer(), '/').'/api/v1',
            self::ResourceServer => null,
        };
    }

    public function defaultThemeCookieDomain(): ?string
    {
        return $this === self::Identity ? '.bherila.net' : null;
    }

    /** @return list<string> */
    public function defaultThemeAllowedHosts(): array
    {
        return $this === self::Identity ? ['bherila.net'] : [];
    }

    public static function validatedAbsoluteUrl(mixed $value, string $name): string
    {
        if (! is_string($value) || $value === '' || strlen($value) > 2048) {
            throw new InvalidArgumentException("{$name} must be an absolute HTTPS URL.");
        }

        try {
            $parts = parse_url($value);
        } catch (\ValueError) {
            $parts = false;
        }
        $host = is_array($parts) ? strtolower((string) ($parts['host'] ?? '')) : '';
        $scheme = is_array($parts) ? strtolower((string) ($parts['scheme'] ?? '')) : '';
        if (! is_array($parts)
            || $host === ''
            || filter_var($value, FILTER_VALIDATE_URL) === false
            || ! self::isValidUrlHost($host)
            || (isset($parts['port']) && ($parts['port'] < 1 || $parts['port'] > 65535))
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['query'])
            || isset($parts['fragment'])
            || ($scheme !== 'https' && ! self::allowsLoopbackHttp($scheme, $host))) {
            throw new InvalidArgumentException("{$name} must be an absolute HTTPS URL.");
        }

        return $value;
    }

    /**
     * An issuer is an origin, or, for a provider embedded under a prefix, that origin and
     * exactly the prefix path (RFC 8414 section 3 derives the metadata URL from it).
     */
    public static function validatedIssuerUrl(mixed $value, string $name, ?string $mountPath = null): string
    {
        $issuer = self::validatedAbsoluteUrl($value, $name);
        $path = rtrim((string) parse_url($issuer, PHP_URL_PATH), '/');

        if ($mountPath !== null && $mountPath !== '/') {
            if ($path !== rtrim($mountPath, '/')) {
                throw new InvalidArgumentException("{$name} must end in the embedded prefix {$mountPath}.");
            }
        } elseif ($path !== '') {
            throw new InvalidArgumentException("{$name} must not contain a path.");
        }

        return rtrim($issuer, '/');
    }

    public static function validatedThemeCookieDomain(mixed $value, string $name = 'AUTH_MANAGER_THEME_COOKIE_DOMAIN'): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }
        if (! is_string($value) || ! self::isValidHostname(ltrim($value, '.'))) {
            throw new InvalidArgumentException($name.' must be a DNS domain.');
        }

        return '.'.ltrim(strtolower($value), '.');
    }

    /** @param list<string> $hosts @return list<string> */
    public static function validatedThemeAllowedHosts(array $hosts, ?string $cookieDomain): array
    {
        $domain = $cookieDomain === null ? null : ltrim($cookieDomain, '.');
        $validated = [];
        foreach ($hosts as $host) {
            $host = strtolower(trim($host));
            if (! self::isValidHostname($host)
                || ($domain !== null && $host !== $domain && ! str_ends_with($host, '.'.$domain))) {
                throw new InvalidArgumentException('AUTH_MANAGER_THEME_ALLOWED_HOSTS must contain hosts within the theme cookie domain.');
            }
            $validated[] = $host;
        }

        return array_values(array_unique($validated));
    }

    private static function allowsLoopbackHttp(string $scheme, string $host): bool
    {
        return $scheme === 'http'
            && in_array((string) env('APP_ENV', 'production'), ['local', 'testing'], true)
            && in_array($host, ['localhost', '127.0.0.1', '[::1]', '::1'], true);
    }

    private static function isValidUrlHost(string $host): bool
    {
        if ($host === 'localhost') {
            return true;
        }

        $ip = str_starts_with($host, '[') && str_ends_with($host, ']')
            ? substr($host, 1, -1)
            : $host;

        return filter_var($ip, FILTER_VALIDATE_IP) !== false || self::isValidHostname($host);
    }

    private static function isValidHostname(string $host): bool
    {
        return $host !== ''
            && strlen($host) <= 253
            && preg_match('/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i', $host) === 1;
    }
}
