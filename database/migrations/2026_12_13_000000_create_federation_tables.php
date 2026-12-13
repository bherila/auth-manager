<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Identity federation, phase 1 foundation (docs/federation.md): the upstream identity providers an
 * installation may delegate sign-in to, the sign-in rules that route an email domain to one of
 * them, the upstream identities linked to local accounts, and the stored emergency-access
 * administrator designation.
 *
 * Issuers, upstream subjects and domains are compared byte for byte, so on MySQL and MariaDB they
 * are `ascii` with `ascii_bin` collation, as `users.subject` is (docs/identity-subjects.md).
 *
 * A linked identity is never deleted: unlinking it, deleting its account or deleting its provider
 * retires the row (`retired_at`, `user_id` null, `former_user_id` kept), so its issuer + subject
 * pair stays claimed and resolves to no account until an explicit new binding takes it over.
 * Retired rows leave `user_id` null, which no unique index counts, so the account can be linked
 * to that provider again.
 *
 * Index names are explicit and pass through ProviderSchema::name(). Additive: the previous
 * release never reads these tables.
 */
return new class extends Migration
{
    public function up(): void
    {
        $binary = in_array(Schema::getConnection()->getDriverName(), ['mysql', 'mariadb'], true);
        $exact = static function ($column) use ($binary): void {
            if ($binary) {
                $column->charset('ascii')->collation('ascii_bin');
            }
        };

        Schema::create('identity_providers', function (Blueprint $table) use ($exact): void {
            $table->id();
            $exact($table->string('key', 64));
            $table->string('display_name', 120);
            $table->string('type', 32);
            $exact($table->string('issuer', 255));
            $table->string('client_id', 191);
            // The name of a secret held in deployment configuration, never the secret itself.
            $exact($table->string('client_secret_reference', 64)->nullable());
            $table->boolean('enabled')->default(false);
            // RFC 9207 `iss` on the upstream's authorization response: required, advertised or when_present.
            $table->string('callback_issuer_policy', 16)->default('required');
            $table->timestamps();

            $table->unique('key', ProviderSchema::name('auth_mgr_identity_providers_key_unique'));
            $table->unique('issuer', ProviderSchema::name('auth_mgr_identity_providers_issuer_unique'));
        });

        Schema::create('sign_in_rules', function (Blueprint $table): void {
            $table->id();
            // A rule's provider cannot be deleted while the rule exists.
            $table->foreignId('identity_provider_id')
                ->constrained('identity_providers', indexName: ProviderSchema::name('auth_mgr_sign_in_rules_provider_fk'))->restrictOnDelete();
            $table->boolean('enabled')->default(false);
            $table->string('mode', 16);
            $table->string('upstream_prompt', 16)->default('confirm');
            $table->string('fallback_mode', 24)->default('never');
            $table->json('fallback_methods')->nullable();
            $table->unsignedSmallInteger('refresh_window_days')->default(7);
            $table->timestamps();

            $table->index('identity_provider_id', ProviderSchema::name('auth_mgr_sign_in_rules_provider'));
        });

        // Every domain a rule claims, its own and its aliases. Unique across all rules, so two
        // rules can never claim one domain, whatever reaches the database.
        Schema::create('sign_in_rule_domains', function (Blueprint $table) use ($exact): void {
            $table->id();
            $table->foreignId('sign_in_rule_id')
                ->constrained('sign_in_rules', indexName: ProviderSchema::name('auth_mgr_sign_in_rule_domains_rule_fk'))->cascadeOnDelete();
            $exact($table->string('domain', 253));
            $table->boolean('alias')->default(false);

            $table->unique('domain', ProviderSchema::name('auth_mgr_sign_in_rule_domains_unique'));
            $table->index('sign_in_rule_id', ProviderSchema::name('auth_mgr_sign_in_rule_domains_rule'));
        });

        Schema::create('linked_identities', function (Blueprint $table) use ($exact): void {
            $table->id();
            $table->foreignId('user_id')->nullable()
                ->constrained('users', indexName: ProviderSchema::name('auth_mgr_linked_identities_user_fk'))->nullOnDelete();
            // Kept after the account is purged, for the audit trail and restore checks.
            $table->unsignedBigInteger('former_user_id')->nullable();
            $table->foreignId('identity_provider_id')->nullable()
                ->constrained('identity_providers', indexName: ProviderSchema::name('auth_mgr_linked_identities_provider_fk'))->nullOnDelete();
            $exact($table->string('issuer', 255));
            $exact($table->string('upstream_subject', 191));
            $table->string('linked_by', 8);
            $table->dateTime('linked_at');
            // Moves only on a completed upstream sign-in through this link.
            $table->dateTime('last_authenticated_at')->nullable();
            // The refresh window's renewal time, kept apart from last_authenticated_at.
            $table->dateTime('window_renewed_at')->nullable();
            // How the binding was proven: administrator or upstream_sign_in.
            $table->string('verification_source', 32);
            // The address the upstream returned with positive proof, if any. Linking evidence only:
            // it never proves the local address (docs/federation.md).
            $table->string('verified_email', 255)->nullable();
            $table->dateTime('retired_at')->nullable();
            $table->string('retired_reason', 24)->nullable();
            $table->timestamps();

            $table->unique(['issuer', 'upstream_subject'], ProviderSchema::name('auth_mgr_linked_identities_subject_unique'));
            $table->unique(['user_id', 'identity_provider_id'], ProviderSchema::name('auth_mgr_linked_identities_user_provider_unique'));
            $table->index('identity_provider_id', ProviderSchema::name('auth_mgr_linked_identities_provider'));
            $table->index('former_user_id', ProviderSchema::name('auth_mgr_linked_identities_former_user'));
        });

        Schema::create('emergency_access_designations', function (Blueprint $table): void {
            $table->id();
            $table->foreignId('user_id')
                ->constrained('users', indexName: ProviderSchema::name('auth_mgr_emergency_access_user_fk'))->cascadeOnDelete();
            $table->foreignId('designated_by')->nullable()
                ->constrained('users', indexName: ProviderSchema::name('auth_mgr_emergency_access_designated_by_fk'))->nullOnDelete();
            $table->dateTime('designated_at');
            $table->timestamps();

            $table->unique('user_id', ProviderSchema::name('auth_mgr_emergency_access_user_unique'));
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('emergency_access_designations');
        Schema::dropIfExists('linked_identities');
        Schema::dropIfExists('sign_in_rule_domains');
        Schema::dropIfExists('sign_in_rules');
        Schema::dropIfExists('identity_providers');
    }
};
