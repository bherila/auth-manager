<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Invite codes (docs/application-access-lists.md, "Invite codes"): a code for one application,
 * with a number of uses, an expiry and revocation. Only its hash is stored. Redeeming one mints an
 * invitation to the address given, so the address is proven before an account is created; the
 * invitation records the code. Additive: the previous release ignores both.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('application_invite_codes', function (Blueprint $table): void {
            $table->id();
            $table->foreignId('registered_application_id')->constrained('registered_applications')->cascadeOnDelete();
            $table->char('code_hash', 64)->unique('app_invite_codes_hash_unique');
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
            $table->index('registered_application_id', 'app_invite_codes_application');
        });

        Schema::table('access_invitations', function (Blueprint $table): void {
            $table->foreignId('invite_code_id')->nullable()->after('requesting_client_id')
                ->constrained('application_invite_codes', indexName: 'access_invitations_invite_code_fk')->nullOnDelete();
        });
    }

    public function down(): void
    {
        Schema::table('access_invitations', function (Blueprint $table): void {
            $table->dropForeign('access_invitations_invite_code_fk');
            $table->dropColumn('invite_code_id');
        });
        Schema::dropIfExists('application_invite_codes');
    }
};
