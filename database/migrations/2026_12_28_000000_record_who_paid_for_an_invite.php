<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Whose allowance paid for an invitation or an invite code, when that invitation of theirs expires,
 * and when it was settled (docs/application-access-lists.md, "Inviting"), so it is given back to the
 * right person, at most once, and only if one was spent. `personal` marks a code its owner manages.
 *
 * Per application: how many days its invitations last (null: the operator's default), and whether
 * one that expires unaccepted is given back. Both start as they were.
 *
 * Additive: the previous release ignores every column, and may keep inviting after this has run.
 * What it sends has neither a payer nor a settled time, and InviteAuthority::settle() then gives it
 * back as that release would, so nothing needs filling in here.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::connection(config('passport.connection'))->table('registered_applications', function (Blueprint $table): void {
            $table->unsignedSmallInteger('invitation_days')->nullable()->after('default_invite_allowance');
            $table->boolean('return_expired_invites')->default(false)->after('invitation_days');
        });
        Schema::table('access_invitations', function (Blueprint $table): void {
            $table->foreignId('allowance_subject')->nullable()->after('registration')
                ->constrained('users', indexName: ProviderSchema::name('access_invitations_allowance_subject_fk'))->nullOnDelete();
            $table->dateTime('allowance_expires_at')->nullable()->after('allowance_subject');
            $table->dateTime('allowance_settled_at')->nullable()->after('allowance_expires_at');
        });
        Schema::table('application_invite_codes', function (Blueprint $table): void {
            $table->boolean('personal')->default(false)->after('payload');
            $table->foreignId('allowance_subject')->nullable()->after('personal')
                ->constrained('users', indexName: ProviderSchema::name('app_invite_codes_allowance_subject_fk'))->nullOnDelete();
            $table->dateTime('allowance_expires_at')->nullable()->after('allowance_subject');
            $table->dateTime('allowance_settled_at')->nullable()->after('allowance_expires_at');
        });
    }

    public function down(): void
    {
        Schema::table('application_invite_codes', function (Blueprint $table): void {
            ProviderSchema::dropForeignKeyTo($table, 'allowance_subject', 'users');
            $table->dropColumn(['personal', 'allowance_subject', 'allowance_expires_at', 'allowance_settled_at']);
        });
        Schema::table('access_invitations', function (Blueprint $table): void {
            ProviderSchema::dropForeignKeyTo($table, 'allowance_subject', 'users');
            $table->dropColumn(['allowance_subject', 'allowance_expires_at', 'allowance_settled_at']);
        });
        Schema::connection(config('passport.connection'))->table('registered_applications', function (Blueprint $table): void {
            $table->dropColumn(['invitation_days', 'return_expired_invites']);
        });
    }
};
