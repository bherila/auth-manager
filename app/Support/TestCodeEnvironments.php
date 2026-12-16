<?php

namespace BWH\AuthManager\Support;

/**
 * The environments in which the shared library's fixed test sign-in code may be accepted.
 *
 * The library reads an empty list as "every environment", so this never returns one: a
 * blank or unusable setting falls back to the default. The library matches each entry as
 * a pattern, so only plain names are kept: a wildcard could otherwise match `production`,
 * which is never returned whatever the setting says.
 */
final class TestCodeEnvironments
{
    /** @var list<string> */
    public const DEFAULT = ['local', 'testing'];

    /** @return list<string> */
    public static function parse(mixed $value): array
    {
        $environments = array_values(array_unique(array_filter(
            array_map(static fn (string $name): string => strtolower(trim($name)), explode(',', is_string($value) ? $value : '')),
            static fn (string $name): bool => preg_match('/\A[a-z0-9_-]+\z/', $name) === 1 && $name !== 'production',
        )));

        return $environments === [] ? self::DEFAULT : $environments;
    }
}
