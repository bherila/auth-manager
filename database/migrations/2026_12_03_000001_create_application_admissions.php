<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Admissions (docs/application-access-lists.md): how and when a person first gained access to an
 * application whose access list is active, and who invited them. Written once per person and
 * application, never changed. Additive: the previous release ignores it.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('application_admissions', function (Blueprint $table): void {
            $table->id();
            $table->foreignId('registered_application_id')
                ->constrained('registered_applications', indexName: ProviderSchema::generated('application_admissions_registered_application_id_foreign'))->cascadeOnDelete();
            $table->foreignId('subject')->constrained('users')->cascadeOnDelete();
            $table->string('source', 32);
            $table->string('source_id', 64)->nullable();
            $table->foreignId('invited_by')->nullable()->constrained('users')->nullOnDelete();
            $table->timestamp('admitted_at');
            $table->timestamps();
            $table->unique(['registered_application_id', 'subject'], ProviderSchema::name('app_admissions_unique'));
            $table->index('subject', ProviderSchema::name('app_admissions_subject'));
            $table->index('invited_by', ProviderSchema::name('app_admissions_invited_by'));
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('application_admissions');
    }
};
