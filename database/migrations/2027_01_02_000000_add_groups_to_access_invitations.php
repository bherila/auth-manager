<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Access groups the invited person joins when they accept (docs/access-groups.md, "Joining by
 * invitation"): the groups' ids, who chose them last with their credential generation then, and
 * what became of each at acceptance.
 *
 * Ids rather than a table of links: they are read and changed under the invitation's own lock, and
 * one whose group is deleted stays, so the outcome can say so. Group ids are never reused.
 *
 * Additive: the previous release ignores every column. An invitation accepted by it joins no groups.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('access_invitations', function (Blueprint $table): void {
            $table->json('access_group_ids')->nullable()->after('access');
            $table->foreignId('groups_chosen_by')->nullable()->after('access_group_ids')
                ->constrained('users', indexName: ProviderSchema::name('access_invitations_groups_chosen_by_fk'))->nullOnDelete();
            $table->unsignedInteger('groups_chooser_credential_version')->nullable()->after('groups_chosen_by');
            $table->json('groups_outcome')->nullable()->after('groups_chooser_credential_version');
        });
    }

    public function down(): void
    {
        Schema::table('access_invitations', function (Blueprint $table): void {
            ProviderSchema::dropForeignKeyTo($table, 'groups_chosen_by', 'users');
            $table->dropColumn(['access_group_ids', 'groups_chosen_by', 'groups_chooser_credential_version', 'groups_outcome']);
        });
    }
};
