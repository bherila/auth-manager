<?php

namespace BWH\AuthManager\Services\Federation\Connect;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\RegisteredApplication;

/** A readable key for an instance, from its address: `https://id.example.test` is `id-example-test`. */
final class InstanceName
{
    /** Leaves room for a `-2` suffix within {@see IdentityProvider::KEY_PATTERN} and {@see RegisteredApplication::KEY_PATTERN}. */
    private const int LENGTH = 56;

    public static function key(string $issuer): string
    {
        $address = parse_url($issuer, PHP_URL_HOST).'-'.parse_url($issuer, PHP_URL_PATH);
        $key = trim((string) preg_replace('/[^a-z0-9]+/', '-', strtolower($address)), '-');

        return rtrim(substr(preg_match('/\A[a-z]/', $key) === 1 ? $key : 'id-'.$key, 0, self::LENGTH), '-');
    }
}
