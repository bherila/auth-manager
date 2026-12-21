<?php

namespace BWH\AuthManager\Support;

use Illuminate\Http\Exceptions\HttpResponseException;
use Illuminate\Http\JsonResponse;

/**
 * How long a sign-in counts as fresh for the actions that ask for one, and the purposes that ask.
 *
 * One window serves every purpose (docs/account-security.md, "Signing in again"). The purposes
 * still differ in which methods prove them, which is where the protection is: viewing as someone
 * needs a passkey with user verification, managing credentials needs more than a password.
 */
final class FreshSignIn
{
    public const string ADMIN = 'admin';

    public const string APP_ACCESS = 'app_access';

    public const string VIEW_AS = 'view_as';

    public const string CREDENTIALS = 'credentials';

    public const array PURPOSES = [self::ADMIN, self::APP_ACCESS, self::VIEW_AS, self::CREDENTIALS];

    /** The `error` a refused write answers with; the pages' sign-in-again bar listens for it. */
    public const string REQUIRED = 'fresh_sign_in_required';

    public const int DEFAULT_MINUTES = 15;

    public const int MIN_MINUTES = 5;

    public const int MAX_MINUTES = 30;

    public static function seconds(): int
    {
        $minutes = (int) config('auth-manager.sign_in.fresh_minutes', self::DEFAULT_MINUTES);

        return 60 * min(self::MAX_MINUTES, max(self::MIN_MINUTES, $minutes));
    }

    /** A recorded credential time, as an integer, or null for anything that isn't one. */
    public static function timestamp(mixed $at): ?int
    {
        if (is_int($at)) {
            return $at;
        }

        return is_string($at) && ctype_digit($at) ? (int) $at : null;
    }

    /** When a sign-in at this time stops counting, or null when it already has (or never did). */
    public static function until(mixed $at): ?int
    {
        $at = self::timestamp($at);
        $now = now()->getTimestamp();

        return $at !== null && $at <= $now && $at >= $now - self::seconds() ? $at + self::seconds() : null;
    }

    public static function fresh(mixed $at): bool
    {
        return self::until($at) !== null;
    }

    /** The later of two expiries, either of which may be missing. */
    public static function later(?int $first, ?int $second): ?int
    {
        return $first === null ? $second : ($second === null ? $first : max($first, $second));
    }

    /**
     * Refuse a write that needs a recent sign-in for this purpose.
     */
    public static function refuse(string $purpose, string $message): never
    {
        throw new HttpResponseException(self::response($purpose, $message));
    }

    public static function response(string $purpose, string $message): JsonResponse
    {
        return new JsonResponse(['message' => $message, 'error' => self::REQUIRED, 'purpose' => $purpose], 403, ['Cache-Control' => 'private, no-store']);
    }
}
