<?php

use BWH\AuthManager\Services\AccessLists\DelegatedRolesUpgrade;
use Illuminate\Database\Migrations\Migration;

/**
 * Delegated administration is given on access lists: every `access-view:`, `access-manage:`,
 * `access-directory:` and `access-invite:<application>` role becomes an allow entry for that
 * person on that application's list, and the role is taken off ({@see DelegatedRolesUpgrade},
 * docs/application-access-lists.md). Data only. While it runs, the previous release finds the roles
 * gone and refuses delegated administration until this release serves: it fails closed.
 *
 * Not reversible: the entries stay, and the previous release ignores them.
 */
return new class extends Migration
{
    public function up(): void
    {
        $upgrade = app(DelegatedRolesUpgrade::class);
        if ($upgrade->pending()) {
            $upgrade->run();
        }
    }

    public function down(): void
    {
        // The entries stay: nothing guesses roles back from them.
    }
};
