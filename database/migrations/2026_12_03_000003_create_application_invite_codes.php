<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Invite codes (docs/application-access-lists.md, "Invite codes"): a code for one application,
 * with a number of uses, an expiry and revocation. Only its hash is stored. Redeeming one mints an
 * invitation to the address given, so the address is proven before an account is created; the
 * invitation records the code. Every person who redeems a code is recorded once
 * (`application_invite_code_redemptions`): that is what `uses` counts, and what an application reads
 * to learn what each person redeemed. Additive: the previous release ignores all three.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('application_invite_codes', function (Blueprint $table): void {
            $table->id();
            $table->foreignId('registered_application_id')
                ->constrained('registered_applications', indexName: ProviderSchema::generated('application_invite_codes_registered_application_id_foreign'))->cascadeOnDelete();
            $table->char('code_hash', 64)->unique(ProviderSchema::name('app_invite_codes_hash_unique'));
            $table->string('hint', 8);
            $table->string('label', 120)->nullable();
            $table->foreignId('owner')->nullable()->constrained('users')->nullOnDelete();
            $table->unsignedInteger('max_uses');
            $table->unsignedInteger('uses')->default(0);
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('revoked_at')->nullable();
            $table->foreignId('revoked_by')->nullable()->constrained('users')->nullOnDelete();
            $table->foreignId('created_by')->nullable()->constrained('users')->nullOnDelete();
            $table->json('payload')->nullable();
            $table->timestamps();
            $table->index('registered_application_id', ProviderSchema::name('app_invite_codes_application'));
        });

        Schema::create('application_invite_code_redemptions', function (Blueprint $table): void {
            $table->id();
            $table->foreignId('application_invite_code_id')->constrained('application_invite_codes', indexName: ProviderSchema::name('app_invite_code_redemptions_code_fk'))->cascadeOnDelete();
            $table->foreignId('user_id')->constrained('users', indexName: ProviderSchema::name('app_invite_code_redemptions_user_fk'))->cascadeOnDelete();
            $table->timestamp('redeemed_at');
            $table->unique(['application_invite_code_id', 'user_id'], ProviderSchema::name('app_invite_code_redemptions_unique'));
            $table->index(['user_id', 'id'], ProviderSchema::name('app_invite_code_redemptions_user'));
        });

        Schema::table('access_invitations', function (Blueprint $table): void {
            $table->foreignId('invite_code_id')->nullable()->after('requesting_client_id')
                ->constrained('application_invite_codes', indexName: ProviderSchema::name('access_invitations_invite_code_fk'))->nullOnDelete();
        });
    }

    public function down(): void
    {
        Schema::table('access_invitations', function (Blueprint $table): void {
            $table->dropForeign(ProviderSchema::existingForeignKey($table->getTable(), 'access_invitations_invite_code_fk'));
            $table->dropColumn('invite_code_id');
        });
        Schema::dropIfExists('application_invite_code_redemptions');
        Schema::dropIfExists('application_invite_codes');
    }
};
