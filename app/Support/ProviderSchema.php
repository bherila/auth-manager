<?php

namespace BWH\AuthManager\Support;

use Illuminate\Database\Schema\Blueprint;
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
 *
 * A name Laravel would generate that `prefix_indexes` and the default prefix take past
 * MySQL's 64 characters is spelled out instead, through generated(): exactly what Laravel
 * generates standalone, and embedded what `prefix_indexes` generated, shortened past 64.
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

        return self::shortened($prefix.$name);
    }

    /**
     * `$name`, a name Laravel generates (`<table>_<columns>_<type>`), as `prefix_indexes` generates
     * it on the current migration connection: behind the lowercased prefix, whatever the table
     * name starts with, and shortened past MySQL's identifier limit. Unchanged with no prefix.
     */
    public static function generated(string $name, ?string $connection = null): string
    {
        return self::prefixedGenerated(DB::connection($connection)->getTablePrefix(), $name);
    }

    /** generated() for `$prefix`. */
    public static function prefixedGenerated(string $prefix, string $name): string
    {
        return $prefix === '' ? $name : self::shortened(self::generatedPrefix($prefix).$name);
    }

    /** The prefix as Laravel writes it into the names it generates. */
    private static function generatedPrefix(string $prefix): string
    {
        return str_replace(['-', '.'], '_', strtolower($prefix));
    }

    private static function shortened(string $name): string
    {
        if (strlen($name) <= self::MAX_IDENTIFIER_LENGTH) {
            return $name;
        }

        $hash = substr(hash('sha256', $name), 0, 8);

        return substr($name, 0, self::MAX_IDENTIFIER_LENGTH - strlen($hash) - 1).'_'.$hash;
    }

    /** The index on `$table` named `$name`, prefixed or as an older release created it. */
    public static function existingIndex(string $table, string $name): string
    {
        return self::existing($name, array_column(Schema::getIndexes($table), 'name'));
    }

    /** The foreign key on `$table` named `$name`, prefixed or as an older release created it. */
    public static function existingForeignKey(string $table, string $name): string
    {
        return self::existing($name, array_column(Schema::getForeignKeys($table), 'name'));
    }

    /**
     * Drops `$table`'s foreign key from `$column` to `$foreignTable`, whatever an install named it:
     * by its name, or by its column where the engine names none (SQLite). Nothing if there is none,
     * as on a table that predates the migration that would have added it.
     *
     * A down() that keeps its table drops the keys it added this way, so an earlier down() can drop
     * the table they reference: MySQL and MariaDB refuse while a key still points at it.
     */
    public static function dropForeignKeyTo(Blueprint $table, string $column, string $foreignTable): void
    {
        $referenced = DB::connection()->getTablePrefix().$foreignTable;
        foreach (Schema::getForeignKeys($table->getTable()) as $foreignKey) {
            if ($foreignKey['columns'] === [$column] && strcasecmp((string) $foreignKey['foreign_table'], $referenced) === 0) {
                $table->dropForeign($foreignKey['name'] ?? [$column]);
            }
        }
    }

    /**
     * Whichever of `$name`'s forms `$present` holds, else name(). The provider names it name(),
     * or generated() for a name Laravel used to generate; an older release created the bare
     * name, or the name `prefix_indexes` generated, not shortened past 64 characters.
     *
     * @param  array<int, string|null>  $present
     */
    private static function existing(string $name, array $present): string
    {
        $prefix = DB::connection()->getTablePrefix();
        $prefixed = self::name($name);
        $generated = $prefix === '' ? $name : self::generatedPrefix($prefix).$name;
        foreach ([$prefixed, self::generated($name), $generated, $name] as $candidate) {
            if (in_array($candidate, $present, true)) {
                return $candidate;
            }
        }

        return $prefixed;
    }
}
