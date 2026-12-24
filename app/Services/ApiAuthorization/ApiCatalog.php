<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Support\AuthManagerProfile;
use InvalidArgumentException;
use JsonException;

/** Freeze a reviewed catalog into configuration. Never consult the network or registry at boot. */
final class ApiCatalog
{
    private const MAX_BYTES = 1_048_576;

    /** @return array{apis:array, errors:list<string>, omitted_resource_api:?string, sha256?:string, file?:?string} the digest of the content that was read, and the file it came from */
    public static function load(string $issuer, mixed $file, mixed $inline, ?string $legacyResource = null): array
    {
        $invalid = ['apis' => [], 'errors' => ['Invalid API catalog source or format.'], 'omitted_resource_api' => null];
        if ($file === null && $inline === null) {
            // Keep the single-resource deployment on its existing token and
            // introspection path. Only explicit entries can opt in to API tokens.
            $legacy = $legacyResource === null ? [] : ['legacy' => [
                'legacy' => true, 'enabled' => true, 'default_resource' => 'default',
                'resources' => ['default' => ['identifier' => $legacyResource,
                    'scopes' => AuthManagerProfile::ResourceServer->resourceRequiredScopes()]],
                'policy' => ['user_access' => 'open', 'dynamic_registration' => true],
            ]];

            return [...$invalid, 'errors' => [], 'apis' => $legacy];
        }
        if ($file !== null) {
            if ($inline !== null || ! is_string($file) || ! str_starts_with($file, '/') || str_contains($file, "\0") || ! is_file($file)) {
                return $invalid;
            }
            $inline = @file_get_contents($file, length: self::MAX_BYTES + 1);
        }
        if (! is_string($inline) || strlen($inline) > self::MAX_BYTES) {
            return $invalid;
        }
        // The release engine requires the file to be the one its release carries, so none is ignored.
        $read = ['sha256' => hash('sha256', $inline), 'file' => $file];
        $invalid = [...$invalid, ...$read];
        try {
            $catalog = json_decode($inline, true, 24, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return $invalid;
        }

        $source = $catalog['source'] ?? null;
        $kind = $source['kind'] ?? null;
        $owners = $source['deployed_with'] ?? null;
        $omitted = $catalog['omitted_resource_api'] ?? null;
        if (($catalog['catalog_version'] ?? null) !== 1 || ! is_array($catalog['apis'] ?? null)
            || count($catalog['apis']) > 256 || ! in_array($kind, ['operator', 'application'], true)
            || ($kind === 'application' && ! self::keys($owners))
            || ($omitted !== null && ! self::key($omitted))) {
            return $invalid;
        }

        $apis = $errors = $seen = $conflicts = [];
        foreach ($catalog['apis'] as $key => $api) {
            try {
                self::require(self::key($key) && is_array($api), 'invalid API entry');
                self::require(! array_diff(array_keys($api), ['application', 'name', 'enabled', 'default_resource', 'resources', 'scopes', 'policy', 'fragment']), 'unknown API field');
                self::require(self::key($api['application'] ?? null)
                    && ($kind === 'operator' || in_array($api['application'], $owners, true)), 'unauthorized application');
                self::require(self::label($api['name'] ?? null) && is_bool($api['enabled'] ?? null), 'invalid name or switch');
                self::scopes($api['scopes'] ?? null);
                $api['resources'] = self::resources($api, $issuer);
                foreach ($api['resources'] as $resource) {
                    $id = $resource['identifier'];
                    if (isset($seen[$id])) {
                        $conflicts[$key] = $conflicts[$seen[$id]] = true;
                    }
                    $seen[$id] = $key;
                }
                self::policy($api);
                self::require(is_string($api['fragment']['sha256'] ?? null)
                    && preg_match('/\A[0-9a-f]{64}\z/', $api['fragment']['sha256']) === 1, 'invalid fragment digest');
                $apis[$key] = $api;
            } catch (InvalidArgumentException $error) {
                $errors[] = (self::key($key) ? $key : 'API').': '.$error->getMessage();
            }
        }

        foreach (array_keys($conflicts) as $key) {
            unset($apis[$key]);
            $errors[] = $key.': duplicate resource identifier';
        }
        if ($omitted !== null && ! isset($apis[$omitted])) {
            $errors[] = 'Invalid omitted-resource API.';
            $omitted = null;
        }

        return ['apis' => $apis, 'errors' => $errors, 'omitted_resource_api' => $omitted, ...$read];
    }

    /**
     * Apply the operator's kill switch. A switched off API is treated like one whose entry says
     * `enabled: false`, and its entry is unchanged again once the key is removed, so grants resume.
     * An entry that switches nothing off is only an error for the release check to report.
     */
    public static function switchOff(array $catalog, mixed $value): array
    {
        $catalog['switched_off'] = [];
        if ($value === null) {
            return $catalog;
        }
        foreach (is_string($value) ? explode(',', $value) : [null] as $key) {
            $key = is_string($key) ? trim($key) : null;
            if ($key === '' || in_array($key, $catalog['switched_off'], true)) {
                continue;
            }
            $api = self::key($key) ? $catalog['apis'][$key] ?? null : null;
            if (! self::key($key)) {
                $catalog['errors'][] = 'AUTH_MANAGER_APIS_DISABLED must list API keys separated by commas.';
            } elseif ($api === null || ($api['legacy'] ?? false)) {
                $catalog['errors'][] = $key.': listed in AUTH_MANAGER_APIS_DISABLED, but the catalog has no valid entry for it';
            } else {
                $catalog['apis'][$key]['enabled'] = false;
                $catalog['switched_off'][] = $key;
            }
        }
        $catalog['errors'] = array_values(array_unique($catalog['errors']));

        return $catalog;
    }

    /** Release-only checks never invalidate a running release at midnight. */
    public static function releaseErrors(array $catalog, ?array $applications, string $today): array
    {
        $errors = $catalog['errors'];
        foreach ($catalog['apis'] as $key => $api) {
            if ($api['legacy'] ?? false) {
                continue;
            }
            if ($applications !== null && ! in_array($api['application'], $applications, true)) {
                $errors[] = $key.': unregistered application';
            }
            foreach ($api['resources'] as $resource) {
                if (isset($resource['alias_until']) && $resource['alias_until'] < $today) {
                    $errors[] = $key.': expired alias';
                }
            }
        }

        return $errors;
    }

    private static function require(bool $condition, string $reason): void
    {
        if (! $condition) {
            throw new InvalidArgumentException($reason);
        }
    }

    private static function key(mixed $key): bool
    {
        return is_string($key) && strlen($key) <= RegisteredApplication::KEY_MAX_LENGTH
            && preg_match(RegisteredApplication::KEY_PATTERN, $key) === 1;
    }

    private static function keys(mixed $keys): bool
    {
        return is_array($keys) && array_is_list($keys) && $keys !== [] && count($keys) <= 256 && array_all($keys, self::key(...));
    }

    private static function label(mixed $value): bool
    {
        return is_string($value) && trim($value) !== '' && mb_strlen($value) <= 200 && preg_match('/[\p{C}<>]/u', $value) === 0;
    }

    private static function scopes(mixed $scopes): void
    {
        self::require(is_array($scopes) && $scopes && count($scopes) <= 512, 'invalid scopes');
        foreach ($scopes as $name => $scope) {
            self::require(is_string($name) && preg_match('/\A[a-z][a-z0-9:._-]{0,127}\z/', $name)
                && ! in_array($name, ['identity:read', 'invitations:admit'], true)
                && is_array($scope) && self::label($scope['description'] ?? null)
                && ! array_diff(array_keys($scope), ['description', 'sensitive', 'connection'])
                && (! array_key_exists('sensitive', $scope) || is_bool($scope['sensitive']))
                && (! array_key_exists('connection', $scope) || is_bool($scope['connection']))
                && ($name !== 'mcp:use' || ($scope['connection'] ?? false)), 'invalid scope definition');
        }
    }

    private static function resources(array $api, string $issuer): array
    {
        $resources = $api['resources'] ?? null;
        $default = $api['default_resource'] ?? null;
        self::require(is_array($resources) && count($resources) <= 64 && is_string($default)
            && isset($resources[$default]['scopes']), 'invalid default resource');
        $issuer = rtrim(OAuthResourceIndicator::canonicalize($issuer), '/');
        foreach ($resources as $key => &$resource) {
            // Resource names also permit the documented mcp_alias spelling.
            self::require(is_string($key) && preg_match('/\A[a-z][a-z0-9_-]{0,63}\z/', $key) && is_array($resource), 'invalid resource');
            $url = AuthManagerProfile::validatedAbsoluteUrl($resource['identifier'] ?? null, 'resource');
            $id = OAuthResourceIndicator::canonicalize($url);
            self::require($id !== null && $id !== $issuer && ! str_starts_with($id, $issuer.'/')
                && ! preg_match('~(?:^|/)\.{1,2}(?:/|$)|[%\\\\]~', $id), 'invalid audience');
            $resource['identifier'] = $id;
            if (isset($resource['scopes_from'])) {
                $from = $resource['scopes_from'];
                $date = $resource['alias_until'] ?? null;
                self::require(is_string($from) && isset($resources[$from]['scopes']) && ! isset($resources[$from]['scopes_from'])
                    && ! array_diff(array_keys($resource), ['identifier', 'scopes_from', 'alias_until'])
                    && is_string($date) && preg_match('/\A(\d{4})-(\d{2})-(\d{2})\z/', $date, $m)
                    && checkdate((int) $m[2], (int) $m[3], (int) $m[1]), 'invalid alias');

                continue;
            }
            $scopes = $resource['scopes'] ?? null;
            $required = $resource['requires'] ?? [];
            self::require(! array_diff(array_keys($resource), ['identifier', 'scopes', 'requires'])
                && is_array($scopes) && array_is_list($scopes) && $scopes && count($scopes) <= 512
                && array_all($scopes, fn ($s) => is_string($s) && isset($api['scopes'][$s]))
                && is_array($required) && array_is_list($required) && count($required) <= 512
                && array_all($required, fn ($s) => in_array($s, $scopes, true))
                && array_all($scopes, fn ($s) => ! ($api['scopes'][$s]['connection'] ?? false) || in_array($s, $required, true)), 'invalid resource scopes');
        }

        return $resources;
    }

    /** Seconds in one catalog duration, such as PT5M or P30D. */
    public static function seconds(mixed $duration): int
    {
        self::require(is_string($duration) && preg_match('/\AP(?:(\d{1,3})D|T(\d{1,6})([HMS]))\z/', $duration, $parts), 'invalid duration');

        return ($parts[1] ?? '') !== '' ? (int) $parts[1] * 86400
            : (int) $parts[2] * ['H' => 3600, 'M' => 60, 'S' => 1][$parts[3]];
    }

    private static function policy(array &$api): void
    {
        $policy = $api['policy'] ?? null;
        self::require(is_array($policy) && in_array($policy['user_access'] ?? null, ['granted', 'open', 'application'], true)
            && is_bool($policy['dynamic_registration'] ?? null) && is_bool($policy['first_party_consent_skip'] ?? null), 'invalid policy');
        $access = self::seconds($policy['access_token_ttl'] ?? 'PT5M');
        $idle = self::seconds($policy['refresh_idle'] ?? 'P30D');
        $absolute = self::seconds($policy['refresh_absolute'] ?? 'P90D');
        self::require($access > 0 && $access <= 900 && $idle >= $access && $idle <= $absolute && $absolute <= 365 * 86400, 'invalid token lifetime');
        $api['lifetimes'] = compact('access', 'idle', 'absolute');

        $personal = $policy['personal_tokens'] ?? ['enabled' => false];
        self::require(is_array($personal) && is_bool($personal['enabled'] ?? null), 'invalid personal token policy');
        if ($personal['enabled']) {
            $key = $personal['resource'] ?? null;
            $lifetimes = $personal['lifetimes'] ?? null;
            self::require(is_string($key) && isset($api['resources'][$key]['scopes'])
                && array_all($api['resources'][$key]['scopes'], fn ($scope) => ! ($api['scopes'][$scope]['connection'] ?? false))
                && is_array($lifetimes) && array_is_list($lifetimes) && $lifetimes && count($lifetimes) <= 16
                && array_all($lifetimes, fn ($ttl) => self::seconds($ttl) > 0 && self::seconds($ttl) <= 90 * 86400), 'invalid personal token resource or lifetime');
        }
    }
}
