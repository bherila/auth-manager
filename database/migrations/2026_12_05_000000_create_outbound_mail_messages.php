<?php

use BWH\AuthManager\Support\ProviderSchema;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * What became of the mail this provider sends (docs/mail-delivery.md): one row per message a
 * transport accepted, keyed by its normalized Message-ID so provider feedback can find it, and
 * linked to the invitation or account it was about. No address is stored: `recipient_hash` is a
 * SHA-256 of the normalized address, only so a late bounce for an address an account has since
 * left is not held against the new one. `users.email_bounced_at` flags an account whose address
 * hard-bounced. Additive: the previous release ignores both.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('outbound_mail_messages', function (Blueprint $table): void {
            $table->id();
            $table->string('kind', 40);
            $table->string('message_id', 191)->nullable();
            $table->char('recipient_hash', 64);
            $table->foreignId('access_invitation_id')->nullable()
                ->constrained('access_invitations', indexName: ProviderSchema::name('outbound_mail_invitation_fk'))->cascadeOnDelete();
            $table->foreignId('user_id')->nullable()
                ->constrained('users', indexName: ProviderSchema::name('outbound_mail_user_fk'))->cascadeOnDelete();
            $table->string('state', 24);
            $table->string('bounce_type', 8)->nullable();
            $table->string('bounce_reason', 500)->nullable();
            $table->dateTime('state_changed_at');
            $table->timestamps();

            $table->index('message_id', ProviderSchema::name('outbound_mail_message_id'));
            $table->index(['access_invitation_id', 'id'], ProviderSchema::name('outbound_mail_invitation_latest'));
            $table->index(['user_id', 'id'], ProviderSchema::name('outbound_mail_user_latest'));
            $table->index(['state', 'state_changed_at'], ProviderSchema::name('outbound_mail_state'));
        });

        Schema::table('users', function (Blueprint $table): void {
            $table->dateTime('email_bounced_at')->nullable()->after('email_verified_at');
            // The latest proof that mail reaches the current address. A bounce report about a
            // message sent before it is stale and flags nothing.
            $table->dateTime('email_proven_at')->nullable()->after('email_bounced_at');
        });
    }

    public function down(): void
    {
        Schema::table('users', function (Blueprint $table): void {
            $table->dropColumn(['email_bounced_at', 'email_proven_at']);
        });
        Schema::dropIfExists('outbound_mail_messages');
    }
};
