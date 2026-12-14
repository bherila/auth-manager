<?php

namespace BWH\AuthManager\Models;

use BWH\AuthManager\Services\AccessGroupService;
use Illuminate\Database\Eloquent\Model;

/**
 * A named set of people who are granted the same applications. Membership and the group's
 * applications are expanded into ordinary `oauth_client_grants` rows by
 * {@see AccessGroupService}; sign-in never reads groups directly.
 *
 * @property int $id
 * @property string $name
 * @property string|null $description
 * @property bool $auto_join Every account created from now on joins this group (docs/default-access.md).
 */
class AccessGroup extends Model
{
    public const NAME_MAX_LENGTH = 100;

    public const DESCRIPTION_MAX_LENGTH = 500;

    /**
     * The built-in principals' names on access lists, plus the old label of Authenticated Users. A
     * new or renamed group can't take one, ignoring case and spacing, so a list never shows two
     * principals that read the same. Groups that already have one keep it.
     */
    public const RESERVED_NAMES = ['Everyone', 'Authenticated Users', 'Administrators', 'All users'];

    /** The reserved name `$name` reads as, or null when it reads as none of them. */
    public static function reservedName(string $name): ?string
    {
        $normalized = mb_strtolower((string) preg_replace('/\s+/u', ' ', trim($name)));
        foreach (self::RESERVED_NAMES as $reserved) {
            if (mb_strtolower($reserved) === $normalized) {
                return $reserved;
            }
        }

        return null;
    }

    protected $fillable = ['name', 'description', 'auto_join'];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['auto_join' => 'boolean'];
    }
}
