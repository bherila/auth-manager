<?php

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\EmailKeyConflicts;
use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * One address, one account, on every database: `users.email_key` holds the address trimmed
 * and lower-cased (User::emailKey()) under a unique index. The existing unique index on
 * `email` is case-insensitive only under MySQL's default collation; SQLite and PostgreSQL
 * compare bytes, so `Person@example.test` and `person@example.test` could be two accounts.
 *
 * Refuses, before changing anything, when existing accounts already share a key, naming the
 * account ids (never the addresses). An administrator gives all but one account in each group
 * another address and runs the migration again. Deleting an account is not enough: a deleted
 * account keeps its row, and its address, until its identity is purged. Accounts are never
 * merged: each has its own subject, grants, links and credentials.
 *
 * Additive for the previous release, which may serve while this runs: the column is nullable
 * and the previous release writes accounts without it, and changes addresses without updating
 * it. The current release recomputes the key whenever it saves an account, and its lookups also
 * match an account on its address (User::whereEmailKey()); a later release recomputes every key
 * and drops that branch. Binary collation on MySQL and MariaDB, so the index compares the key
 * exactly rather than folding accents.
 */
return new class extends Migration
{
    public function up(): void
    {
        $groups = EmailKeyConflicts::among(DB::table('users')->select(['id', 'email'])->orderBy('id')->lazyById(500));
        if ($groups !== []) {
            throw new RuntimeException('Accounts share an email address apart from capitalization; give all but one account in each group another address (deleting an account does not free its address until its identity is purged), then migrate again: '.EmailKeyConflicts::describe($groups).'.');
        }

        Schema::table('users', function (Blueprint $table): void {
            $column = $table->string('email_key')->nullable()->after('email');
            if (in_array(Schema::getConnection()->getDriverName(), ['mysql', 'mariadb'], true)) {
                $column->charset('utf8mb4')->collation('utf8mb4_bin');
            }
        });

        DB::table('users')->select(['id', 'email'])->orderBy('id')->chunkById(500, function ($rows): void {
            foreach ($rows as $row) {
                DB::table('users')->where('id', $row->id)->update(['email_key' => User::emailKey((string) $row->email)]);
            }
        });

        Schema::table('users', function (Blueprint $table): void {
            $table->unique('email_key', ProviderSchema::name('users_email_key_unique'));
        });
    }

    public function down(): void
    {
        Schema::table('users', function (Blueprint $table): void {
            $table->dropUnique(ProviderSchema::name('users_email_key_unique'));
            $table->dropColumn('email_key');
        });
    }
};
