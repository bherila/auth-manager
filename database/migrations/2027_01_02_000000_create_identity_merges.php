<?php

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Merging two accounts of one person (docs/identity-merges.md).
 *
 * `users.mailbox_key` names the mailbox behind an address whose provider delivers several
 * spellings to one mailbox (User::mailboxKey()). It is deliberately not unique: accounts that
 * already share a mailbox keep working, and are offered for merging instead of failing this
 * migration. `users.merged_into_id` marks an account that was merged and names the one kept.
 *
 * Additive for the previous release. It ignores both columns, and a merged account is also
 * disabled, so that release refuses its sign-in too.
 */
return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasColumn('users', 'mailbox_key')) {
            Schema::table('users', function (Blueprint $table): void {
                $column = $table->string('mailbox_key')->nullable()->after('email_key');
                if (in_array(Schema::getConnection()->getDriverName(), ['mysql', 'mariadb'], true)) {
                    $column->charset('utf8mb4')->collation('utf8mb4_bin');
                }
                $table->unsignedBigInteger('merged_into_id')->nullable();
                $table->index('mailbox_key', ProviderSchema::name('users_mailbox_key'));
                $table->index('merged_into_id', ProviderSchema::name('users_merged_into'));
            });
        }

        DB::table('users')->select(['id', 'email'])->orderBy('id')->chunkById(500, function ($rows): void {
            foreach ($rows as $row) {
                if (($key = User::mailboxKey((string) $row->email)) !== null) {
                    DB::table('users')->where('id', $row->id)->update(['mailbox_key' => $key]);
                }
            }
        });

        if (! Schema::hasTable('identity_merges')) {
            Schema::create('identity_merges', function (Blueprint $table): void {
                $exact = static function ($column): void {
                    if (in_array(Schema::getConnection()->getDriverName(), ['mysql', 'mariadb'], true)) {
                        $column->charset('ascii')->collation('ascii_bin');
                    }
                };
                $table->id();
                $table->uuid('public_id');
                // Row ids, without foreign keys: the accounts' own lifecycle removes these rows.
                $table->unsignedBigInteger('user_id');
                $table->unsignedBigInteger('into_user_id');
                $exact($table->string('subject', 64));
                $exact($table->string('into_subject', 64));
                $table->unsignedBigInteger('merged_by')->nullable();
                $table->dateTime('merged_at');
                $table->timestamps();
                $table->unique('public_id', ProviderSchema::name('identity_merges_public_id'));
                $table->unique('user_id', ProviderSchema::name('identity_merges_user'));
                $table->index('into_user_id', ProviderSchema::name('identity_merges_into_user'));
            });
        }

        if (! Schema::hasTable('identity_merge_clients')) {
            Schema::create('identity_merge_clients', function (Blueprint $table): void {
                $table->id();
                $table->foreignId('identity_merge_id')
                    ->constrained('identity_merges', indexName: ProviderSchema::name('identity_merge_clients_merge_fk'))->cascadeOnDelete();
                $table->string('oauth_client_id', 191);
                $table->string('oauth_client_name');
                $table->dateTime('acknowledged_at')->nullable();
                $table->timestamps();
                $table->unique(['identity_merge_id', 'oauth_client_id'], ProviderSchema::name('identity_merge_clients_unique'));
                $table->index(['oauth_client_id', 'acknowledged_at', 'id'], ProviderSchema::name('identity_merge_clients_pending'));
            });
        }
    }

    public function down(): void
    {
        Schema::dropIfExists('identity_merge_clients');
        Schema::dropIfExists('identity_merges');
        Schema::table('users', function (Blueprint $table): void {
            $table->dropIndex(ProviderSchema::name('users_mailbox_key'));
            $table->dropIndex(ProviderSchema::name('users_merged_into'));
            $table->dropColumn(['mailbox_key', 'merged_into_id']);
        });
    }
};
