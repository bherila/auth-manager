<?php

namespace BWH\AuthManager\Support;

use BWH\AuthManager\Models\User;
use Illuminate\Database\Connection;
use PDO;
use Pdo\Sqlite;
use RuntimeException;
use WeakMap;

/** Compare an address in a table that may not yet have a current email_key. */
final class EmailAddressMatch
{
    /** @var WeakMap<PDO, true>|null */
    private static ?WeakMap $registered = null;

    /** @return array{string, list<string>} SQL predicate and its bindings */
    public static function predicate(Connection $connection, string $column, string $email): array
    {
        $column = $connection->getQueryGrammar()->wrap($column);
        if ($connection->getDriverName() !== 'sqlite') {
            return ["lower(trim({$column})) = lower(?)", [trim($email)]];
        }

        // SQLite lower() is ASCII-only. Keep the directory comparison local to each
        // PDO, including the host PDO temporarily shared by an embedded import.
        self::register($connection->getPdo());
        self::register($connection->getReadPdo());

        return ["auth_manager_email_key({$column}) = ?", [User::emailKey($email)]];
    }

    private static function register(PDO $pdo): void
    {
        self::$registered ??= new WeakMap;
        if (isset(self::$registered[$pdo])) {
            return;
        }

        $normalize = static fn (?string $value): ?string => $value === null ? null : User::emailKey($value);
        $ok = $pdo instanceof Sqlite
            ? $pdo->createFunction('auth_manager_email_key', $normalize, 1)
            : $pdo->sqliteCreateFunction('auth_manager_email_key', $normalize, 1);
        if (! $ok) {
            throw new RuntimeException('The SQLite email comparison could not be registered.');
        }
        self::$registered[$pdo] = true;
    }
}
