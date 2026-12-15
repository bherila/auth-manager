<?php

use BWH\AuthManager\Services\AccessLists\LegacyAccessUpgrade;
use Illuminate\Database\Migrations\Migration;

/**
 * Access lists are the only access model: every registered application gets one built from
 * the grants and group links that admit people to it today, and group links to clients outside
 * every registered application become direct grants ({@see LegacyAccessUpgrade},
 * docs/application-access-lists.md). Data only, and safe while the previous release serves:
 * it already reads lists and direct grants. `access_group_clients` stays, empty, until a later
 * release drops it.
 *
 * Not reversible: going back would have to guess which entries were grants before.
 */
return new class extends Migration
{
    public function up(): void
    {
        $upgrade = app(LegacyAccessUpgrade::class);
        if ($upgrade->pending()) {
            $upgrade->run();
        }
    }

    public function down(): void
    {
        // Lists stay: the previous release reads them.
    }
};
