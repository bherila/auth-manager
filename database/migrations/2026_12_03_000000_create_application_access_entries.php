<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Application access lists (docs/application-access-lists.md). Each entry allows or denies All
 * users, a group or one person a verb on a registered application. `principal_key` makes the
 * principal unique per application and verb (`all`, `group:<id>`, `person:<subject>`).
 *
 * `registered_applications.access_list_enabled_at` marks the applications whose list decides
 * access. Additive: the previous release ignores both, and no application has an active list
 * until an operator imports one.
 */
return new class extends Migration
{
    public function up(): void
    {
        $passport = config('passport.connection');

        Schema::connection($passport)->table('registered_applications', function (Blueprint $table): void {
            $table->timestamp('access_list_enabled_at')->nullable()->after('enabled');
        });

        Schema::create('application_access_entries', function (Blueprint $table): void {
            $table->id();
            $table->foreignId('registered_application_id')
                ->constrained('registered_applications', indexName: ProviderSchema::generated('application_access_entries_registered_application_id_foreign'))->cascadeOnDelete();
            $table->string('verb', 16)->default('access');
            $table->string('principal', 16);
            $table->string('principal_key', 40);
            $table->foreignId('access_group_id')->nullable()->constrained('access_groups')->cascadeOnDelete();
            $table->foreignId('subject')->nullable()->constrained('users')->cascadeOnDelete();
            $table->string('effect', 8);
            $table->string('source', 32);
            $table->string('source_id', 64)->nullable();
            $table->foreignId('created_by')->nullable()->constrained('users')->nullOnDelete();
            $table->timestamps();
            $table->unique(['registered_application_id', 'verb', 'principal_key'], ProviderSchema::name('app_access_entries_unique'));
            $table->index('subject', ProviderSchema::name('app_access_entries_subject'));
            $table->index('access_group_id', ProviderSchema::name('app_access_entries_group'));
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('application_access_entries');
        Schema::connection(config('passport.connection'))->table('registered_applications', function (Blueprint $table): void {
            $table->dropColumn('access_list_enabled_at');
        });
    }
};
