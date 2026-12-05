<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Provider-issued "view as" sign-ins (docs/impersonation.md): one row per impersonation an
 * administrator started. It records who acted as whom in which application and why, the
 * one-time launch handle (its SHA-256 only), the authorization code and access token it was
 * bound to, and how and when it ended. Deadlines are Unix seconds, so neither a host's timezone
 * nor a connection's can move them.
 *
 * Index names are explicit and pass through ProviderSchema::name(): embedded, an index name can
 * be database-wide and shared with the host, so it carries the provider's table prefix. Additive:
 * the previous release never reads this table.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('provider_impersonations', function (Blueprint $table): void {
            $table->id();
            $table->string('public_id', 64)->unique(ProviderSchema::name('auth_mgr_impersonations_public_unique'));
            // Kept when the actor or the application is deleted: this row is the only record that the
            // target's code and token were issued for an impersonation, and with the actor or the
            // application gone they are refused, never mistaken for an ordinary sign-in.
            $table->foreignId('actor_id')->nullable()->constrained('users', indexName: ProviderSchema::name('auth_mgr_impersonations_actor_fk'))->nullOnDelete();
            $table->unsignedInteger('actor_credential_version');
            $table->foreignId('target_id')->constrained('users', indexName: ProviderSchema::name('auth_mgr_impersonations_target_fk'))->cascadeOnDelete();
            $table->unsignedInteger('target_credential_version');
            $table->foreignId('registered_application_id')->nullable()
                ->constrained('registered_applications', indexName: ProviderSchema::name('auth_mgr_impersonations_application_fk'))->nullOnDelete();
            $table->string('application', 64);
            $table->string('reason', 500);
            $table->char('launch_handle_hash', 64)->unique(ProviderSchema::name('auth_mgr_impersonations_handle_unique'));
            $table->unsignedBigInteger('launch_expires_at');
            $table->dateTime('launched_at')->nullable();
            $table->string('oauth_client_id', 100)->nullable();
            $table->string('auth_code_id', 100)->nullable();
            $table->string('access_token_id', 100)->nullable();
            $table->unsignedBigInteger('expires_at');
            $table->dateTime('ended_at')->nullable();
            $table->string('end_reason', 16)->nullable();
            $table->foreignId('ended_by')->nullable()->constrained('users', indexName: ProviderSchema::name('auth_mgr_impersonations_ended_by_fk'))->nullOnDelete();
            $table->dateTime('target_notified_at')->nullable();
            $table->timestamps();

            $table->index(['target_id', 'ended_at'], ProviderSchema::name('auth_mgr_impersonations_target'));
            $table->index('auth_code_id', ProviderSchema::name('auth_mgr_impersonations_code'));
            $table->index('access_token_id', ProviderSchema::name('auth_mgr_impersonations_token'));
            $table->index(['ended_at', 'expires_at'], ProviderSchema::name('auth_mgr_impersonations_running'));
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('provider_impersonations');
    }
};
