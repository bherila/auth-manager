<?php

namespace BWH\AuthManager\Support;

use Uri\WhatWg\Url;

/**
 * An http(s) address the browser may be sent to, read the way a browser reads it.
 *
 * The value compared and the value redirected to are the same one: both come from the parsed
 * parts, never from the string that was received. An address is refused when it carries
 * credentials, a backslash, whitespace or a control character, when it is not absolute, or when
 * its scheme is not http or https. Scheme and host are lower-cased and a default port is dropped,
 * so `HTTPS://App.Example:443` and `https://app.example` are one origin.
 */
final class WebDestination
{
    private const MAX_LENGTH = 2048;

    private function __construct(
        private readonly string $origin,
        private readonly string $rest,
    ) {}

    public static function parse(mixed $address): ?self
    {
        if (! is_string($address) || $address === '' || strlen($address) > self::MAX_LENGTH
            || preg_match('~[\\\\\x00-\x20\x7f]~', $address) === 1) {
            return null;
        }

        try {
            $url = new Url($address);
        } catch (\Throwable) {
            return null;
        }

        $scheme = strtolower($url->getScheme());
        $host = strtolower((string) $url->getAsciiHost());

        if (! in_array($scheme, ['https', 'http'], true) || $host === ''
            || (string) $url->getUsername() !== '' || (string) $url->getPassword() !== ''
            // The parser drops an empty `user@`; an address written with one is still refused.
            || str_contains((string) preg_replace('~[/?#].*\z~s', '', (string) preg_replace('~\A[^:]*://~', '', $address)), '@')) {
            return null;
        }

        $port = $url->getPort();
        $query = $url->getQuery();
        $fragment = $url->getFragment();

        return new self(
            $scheme.'://'.$host.($port === null ? '' : ':'.$port),
            ($url->getPath() === '' ? '/' : $url->getPath())
                // Null is absent; an empty one was written out (`?`, `#`) and stays.
                .($query === null ? '' : '?'.$query)
                .($fragment === null ? '' : '#'.$fragment),
        );
    }

    /** `scheme://host[:port]`, lower-cased, without a default port. */
    public function origin(): string
    {
        return $this->origin;
    }

    public function sameOriginAs(?self $other): bool
    {
        return $other !== null && hash_equals($this->origin, $other->origin);
    }

    /** The address rebuilt from its parsed parts: the only form that may be redirected to. */
    public function url(): string
    {
        return $this->origin.$this->rest;
    }
}
