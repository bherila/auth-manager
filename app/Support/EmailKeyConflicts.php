<?php

namespace BWH\AuthManager\Support;

use BWH\AuthManager\Models\User;

/**
 * Accounts that would share one address under {@see User::emailKey()}: the same address
 * apart from capitalization or surrounding spaces. The directory holds one account per
 * address, so these must be resolved by an administrator before the key can be unique.
 * Reported by account id only, never by address.
 */
final class EmailKeyConflicts
{
    /**
     * @param  iterable<object{id: int|string, email: string|null}>  $rows
     * @return list<list<int|string>> each group of account ids sharing one key, ids ascending
     */
    public static function among(iterable $rows): array
    {
        $byKey = [];
        foreach ($rows as $row) {
            $byKey[User::emailKey((string) $row->email)][] = $row->id;
        }

        $groups = [];
        foreach ($byKey as $ids) {
            if (count($ids) > 1) {
                sort($ids);
                $groups[] = $ids;
            }
        }
        usort($groups, static fn (array $a, array $b): int => $a[0] <=> $b[0]);

        return $groups;
    }

    /** @param  list<list<int|string>>  $groups */
    public static function describe(array $groups): string
    {
        return implode('; ', array_map(static fn (array $ids): string => 'accounts '.implode(', ', $ids), $groups));
    }
}
