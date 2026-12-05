<?php

namespace BWH\AuthManager\Support;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Names the provider gives its own indexes, unique constraints and foreign keys.
 *
 * Laravel prefixes table names, and with `prefix_indexes` the index names it generates,
 * but never a name a migration spells out. Embedded beside a host in one database, an
 * unprefixed explicit name can collide with the host's: SQLite index names and MySQL
 * foreign key names are database-wide. So every explicit name carries the connection's
 * table prefix (`auth_manager_` embedded, none standalone, where nothing changes).
 *
 * Installations that ran a migration before its name carried the prefix keep the old
 * name until `2026_12_06_000000_prefix_provider_index_names` renames it (SQLite); a
 * `down()` that drops one by name resolves whichever is there.
 */
final class ProviderSchema
{
    /** MySQL and MariaDB refuse longer identifiers. */
    public const MAX_IDENTIFIER_LENGTH = 64;

    /** The explicit name `$name` on the current migration connection. */
    public static function name(string $name, ?string $connection = null): string
    {
        return self::prefixed(DB::connection($connection)->getTablePrefix(), $name);
    }

    /** `$prefix.$name`, shortened deterministically past MySQL's identifier limit. */
    public static function prefixed(string $prefix, string $name): string
    {
        if ($prefix === '' || str_starts_with($name, $prefix)) {
            return $name;
        }

        $prefixed = $prefix.$name;
        if (strlen($prefixed) <= self::MAX_IDENTIFIER_LENGTH) {
            return $prefixed;
        }

        $hash = substr(hash('sha256', $prefixed), 0, 8);

        return substr($prefixed, 0, self::MAX_IDENTIFIER_LENGTH - strlen($hash) - 1).'_'.$hash;
    }

    /** The index on `$table` named `$name`, prefixed or as an older release created it. */
    public static function existingIndex(string $table, string $name): string
    {
        $prefixed = self::name($name);
        $names = array_column(Schema::getIndexes($table), 'name');

        return in_array($prefixed, $names, true) || ! in_array($name, $names, true) ? $prefixed : $name;
    }

    /** The foreign key on `$table` named `$name`, prefixed or as an older release created it. */
    public static function existingForeignKey(string $table, string $name): string
    {
        $prefixed = self::name($name);
        $names = array_column(Schema::getForeignKeys($table), 'name');

        return in_array($prefixed, $names, true) || ! in_array($name, $names, true) ? $prefixed : $name;
    }
}
