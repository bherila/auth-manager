<?php

namespace BWH\AuthManager\Support;

/**
 * Addresses of this provider that leave it in a message: built on the configured application
 * URL, never on the host a request happened to name.
 *
 * A link in an email is opened later, by someone else, somewhere else. The request that caused
 * the email says nothing about where that person should arrive, so its host is not used. Paths
 * come from the router and already carry the mount prefix when the provider is embedded.
 */
final class PublicUrl
{
    /** @param  array<string, mixed>  $parameters */
    public static function route(string $name, array $parameters = []): string
    {
        return self::to(route($name, $parameters, false));
    }

    /** A root-relative path, query string included, on the configured application URL. */
    public static function to(string $path): string
    {
        $base = rtrim((string) config('app.url'), '/');

        // Unconfigured, there is nothing better than the framework's own answer.
        return $base === '' ? url($path) : $base.'/'.ltrim($path, '/');
    }
}
