<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // MySQL commits DDL independently. Keep every stage restartable so a
        // failed later CREATE TABLE can be corrected and safely rerun.
        if (! Schema::hasColumn('users', 'deleted_at')) {
            Schema::table('users', function (Blueprint $table): void {
                $table->softDeletes()->after('credential_version');
            });
        }

        // Embedded on MySQL or MariaDB with `prefix_indexes`, an earlier release created this table
        // and then failed on its generated index name, 69 characters behind the default prefix:
        // MariaDB does not roll back DDL, so the table stayed, without its indexes or unique keys,
        // and with no migration record. Still empty, it is that leftover and is rebuilt; anything
        // else stops the migration instead of guessing.
        if (Schema::hasTable('identity_tombstones') && ! Schema::hasIndex('identity_tombstones', ['provider_purged_at', 'purge_after'])) {
            if (DB::table('identity_tombstones')->exists() || Schema::hasTable('identity_tombstone_clients')) {
                throw new RuntimeException('identity_tombstones exists without its indexes and is in use; refusing to rebuild it.');
            }
            Schema::drop('identity_tombstones');
        }

        if (! Schema::hasTable('identity_tombstones')) {
            Schema::create('identity_tombstones', function (Blueprint $table): void {
                $table->id();
                $table->uuid('public_id')->unique();
                // Deliberately not a foreign key: the reconciliation record must outlive
                // the provider user row it describes.
                $table->unsignedBigInteger('subject')->unique();
                // DATETIME avoids MySQL's legacy implicit-default rules for multiple
                // non-null TIMESTAMP columns; application code supplies every value.
                $table->dateTime('tombstoned_at');
                $table->dateTime('purge_after');
                $table->dateTime('provider_purged_at')->nullable();
                $table->string('purge_reason', 32)->nullable();
                $table->json('unacknowledged_clients')->nullable();
                $table->timestamps();

                $table->index(['provider_purged_at', 'purge_after'], ProviderSchema::generated('identity_tombstones_provider_purged_at_purge_after_index'));
            });
        }

        if (! Schema::hasTable('identity_tombstone_clients')) {
            Schema::create('identity_tombstone_clients', function (Blueprint $table): void {
                $table->id();
                $table->foreignId('identity_tombstone_id')
                    ->constrained('identity_tombstones', indexName: ProviderSchema::generated('identity_tombstone_clients_identity_tombstone_id_foreign'))
                    ->cascadeOnDelete();
                // These are snapshots rather than foreign keys. Removing an OAuth client
                // must not erase evidence that it failed to acknowledge a deletion.
                $table->uuid('oauth_client_id');
                $table->string('oauth_client_name');
                $table->dateTime('acknowledged_at')->nullable();
                $table->timestamps();

                $table->unique(
                    ['identity_tombstone_id', 'oauth_client_id'],
                    ProviderSchema::name('identity_tombstone_client_unique'),
                );
                $table->index(
                    ['oauth_client_id', 'acknowledged_at'],
                    ProviderSchema::name('identity_tombstone_client_pending_index'),
                );
            });
        }
    }

    public function down(): void
    {
        Schema::dropIfExists('identity_tombstone_clients');
        Schema::dropIfExists('identity_tombstones');

        if (Schema::hasColumn('users', 'deleted_at')) {
            Schema::table('users', function (Blueprint $table): void {
                $table->dropSoftDeletes();
            });
        }
    }
};
