<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Invite allowances (docs/application-access-lists.md): how many more invitations one person may
 * send to an application whose access list is active, and until when. A person with no allowance
 * gets `registered_applications.default_invite_allowance` on their first invitation, or, when that
 * is null, is limited only by the list's `invite` entries. Additive: the previous release ignores
 * both.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::connection(config('passport.connection'))->table('registered_applications', function (Blueprint $table): void {
            $table->unsignedInteger('default_invite_allowance')->nullable()->after('access_list_enabled_at');
        });

        Schema::create('application_invite_allowances', function (Blueprint $table): void {
            $table->id();
            $table->foreignId('registered_application_id')
                ->constrained('registered_applications', indexName: ProviderSchema::generated('application_invite_allowances_registered_application_id_foreign'))->cascadeOnDelete();
            $table->foreignId('subject')->constrained('users')->cascadeOnDelete();
            $table->unsignedInteger('remaining');
            $table->timestamp('expires_at')->nullable();
            $table->foreignId('issued_by')->nullable()->constrained('users')->nullOnDelete();
            $table->timestamps();
            $table->unique(['registered_application_id', 'subject'], ProviderSchema::name('app_invite_allowances_unique'));
            $table->index('subject', ProviderSchema::name('app_invite_allowances_subject'));
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('application_invite_allowances');
        Schema::connection(config('passport.connection'))->table('registered_applications', function (Blueprint $table): void {
            $table->dropColumn('default_invite_allowance');
        });
    }
};
