<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * A group may contain other groups: every member of the contained group is a member of the
 * containing one, transitively (docs/access-groups.md). The service refuses an edge that would
 * close a cycle. Purely additive: until a group is nested, membership resolves as before.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('access_group_nestings', function (Blueprint $table): void {
            $table->id();
            $table->foreignId('access_group_id')->constrained('access_groups')->cascadeOnDelete();
            $table->foreignId('member_group_id')->constrained('access_groups')->cascadeOnDelete();
            $table->timestamps();
            $table->unique(['access_group_id', 'member_group_id'], ProviderSchema::name('access_group_nestings_unique'));
            $table->index('member_group_id', ProviderSchema::name('access_group_nestings_member'));
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('access_group_nestings');
    }
};
