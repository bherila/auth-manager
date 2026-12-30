<?php

namespace BWH\AuthManager\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * One message a mail transport accepted, and what the mail provider has said about it since
 * (docs/mail-delivery.md).
 *
 * States, from weakest to strongest claim:
 *
 *   sent_to_provider  The transport accepted the message and returned a Message-ID. A statement
 *                     about a conversation with the mail provider, never about a mailbox. Messages
 *                     sent through a leg that reports nothing back (SMTP, the host's mailer when
 *                     embedded) stay here.
 *   delivered         The provider says a receiving server accepted it.
 *   bounced           The provider says it did not arrive: `hard` (the address does not work) or
 *                     `soft` (it may on a later attempt). `bounce_reason` is the provider's
 *                     sanitized text: third-party plain text, never markup.
 *   complained        The recipient reported it as spam. It arrived.
 *
 * Feedback arrives late, twice and out of order, so a claim replaces the stored one only when it
 * outranks it ({@see self::rank()}): a late `delivered` never hides a bounce.
 *
 * No address is kept: `recipient_hash` is a SHA-256 of the normalized address, used only to tell
 * whether a bounce is about the address an account has now.
 */
class OutboundMailMessage extends Model
{
    public const KIND_ACCESS_INVITATION = 'access_invitation';

    public const KIND_INVITATION_CODE = 'invitation_code';

    public const KIND_EMAIL_PROOF = 'email_proof';

    public const KIND_PASSWORD_RESET_CONFIRMATION = 'password_reset_confirmation';

    /** Telling a person an administrator viewed an application as them (docs/impersonation.md). */
    public const KIND_IMPERSONATION_NOTICE = 'impersonation_notice';

    /** Telling a person a sign-in code they reported was ended and their account signed out (docs/account-security.md). */
    public const KIND_SUSPICIOUS_SIGN_IN_NOTICE = 'suspicious_sign_in_notice';

    /** Telling a person an upstream identity was linked to their account automatically (docs/federation.md). */
    public const KIND_AUTOMATIC_LINK_NOTICE = 'automatic_link_notice';

    /** Telling a person a passkey was added to their account (docs/account-security.md). */
    public const KIND_PASSKEY_ADDED_NOTICE = 'passkey_added_notice';

    /*
     * Mail the shared sign-in library sends itself and reports with `AuthMailSent`, recorded under
     * the library's own kind names (app/Services/Mail/RecordAuthMailSent.php). Spelled out rather than read from
     * the event class so the feedback path does not need it loaded; a test keeps them equal.
     */

    /** The email second factor: the one-time code and its confirm and report links. */
    public const KIND_SIGN_IN_CODE = 'sign_in_code';

    /** The library's own password reset link. */
    public const KIND_PASSWORD_RESET_LINK = 'password_reset_link';

    /** The library's notice that a password was reset with a reset link. */
    public const KIND_PASSWORD_RESET_NOTICE = 'password_reset_notice';

    /** The library's notice that a signed-in person changed their password. */
    public const KIND_PASSWORD_CHANGED_NOTICE = 'password_changed_notice';

    /** Every kind the shared sign-in library reports. */
    public const LIBRARY_KINDS = [self::KIND_SIGN_IN_CODE, self::KIND_PASSWORD_RESET_LINK, self::KIND_PASSWORD_RESET_NOTICE, self::KIND_PASSWORD_CHANGED_NOTICE];

    /** Mail about the account's own address: a hard bounce of one flags the account. */
    public const ACCOUNT_KINDS = [self::KIND_EMAIL_PROOF, self::KIND_PASSWORD_RESET_CONFIRMATION, self::KIND_IMPERSONATION_NOTICE, self::KIND_SUSPICIOUS_SIGN_IN_NOTICE, self::KIND_AUTOMATIC_LINK_NOTICE, self::KIND_PASSKEY_ADDED_NOTICE, ...self::LIBRARY_KINDS];

    public const STATE_SENT_TO_PROVIDER = 'sent_to_provider';

    public const STATE_DELIVERED = 'delivered';

    public const STATE_BOUNCED = 'bounced';

    public const STATE_COMPLAINED = 'complained';

    public const BOUNCE_HARD = 'hard';

    public const BOUNCE_SOFT = 'soft';

    /** The longest stored bounce reason, in code points. */
    public const REASON_MAX_LENGTH = 500;

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return [
            'state_changed_at' => 'datetime',
            'access_invitation_id' => 'integer',
            'user_id' => 'integer',
        ];
    }

    /** The one spelling a Message-ID is stored and matched in: no angle brackets, lower case. */
    public static function normalizeMessageId(?string $messageId): ?string
    {
        if ($messageId === null) {
            return null;
        }
        $normalized = strtolower(trim(trim(trim($messageId), '<>')));

        // A longer value is not one a transport here produced, and truncating it could match another.
        return $normalized === '' || strlen($normalized) > 191 ? null : $normalized;
    }

    public static function recipientHash(string $address): string
    {
        return hash('sha256', AccessInvitation::normalizeEmail($address));
    }

    /**
     * A provider's bounce text made safe to keep and show: valid UTF-8, no control, format, line or
     * paragraph separator or surrogate code points, no email addresses (they would be the
     * recipient's), whitespace collapsed, at most {@see self::REASON_MAX_LENGTH} code points. Empty
     * becomes null. It stays plain text: render it escaped, never as HTML.
     */
    public static function sanitizeReason(mixed $reason): ?string
    {
        if (! is_string($reason)) {
            return null;
        }
        $text = mb_scrub($reason, 'UTF-8');
        $text = (string) preg_replace('/[\p{Cf}\p{Cs}]+/u', '', $text);
        $text = (string) preg_replace('/[\p{Cc}\p{Zl}\p{Zp}\s]+/u', ' ', $text);
        // Quoted local parts first (`"person name"@example.test` may hold spaces), then any other
        // run around an `@`, domain literals (`person@[192.0.2.1]`) included. Over-redacting a
        // stray `@` costs a word of a diagnostic; under-redacting shows someone an address.
        $text = (string) preg_replace('/"[^"]*"@[^\s<>(),;]+/u', '[address]', $text);
        $text = (string) preg_replace('/[^\s<>(),;]*@[^\s<>(),;]+/u', '[address]', $text);
        $text = trim(mb_substr(trim($text), 0, self::REASON_MAX_LENGTH));

        return $text === '' ? null : $text;
    }

    /**
     * Order of claims: a claim replaces the stored one only when it ranks higher. Bad news outranks
     * good, because it is what someone has to act on; a hard bounce outranks a soft one.
     */
    public static function rank(string $state, ?string $bounceType = null): int
    {
        return match ($state) {
            self::STATE_SENT_TO_PROVIDER => 0,
            self::STATE_DELIVERED => 1,
            self::STATE_BOUNCED => $bounceType === self::BOUNCE_HARD ? 3 : 2,
            self::STATE_COMPLAINED => 4,
            default => -1,
        };
    }

    public function supersededBy(string $state, ?string $bounceType = null): bool
    {
        return self::rank($state, $bounceType) > self::rank($this->state, $this->bounce_type);
    }

    public function bounced(): bool
    {
        return $this->state === self::STATE_BOUNCED;
    }

    /** @param  Builder<OutboundMailMessage>  $query */
    public function scopeForMessageId(Builder $query, string $normalized): void
    {
        $query->where('message_id', $normalized);
    }

    /** @return BelongsTo<AccessInvitation, $this> */
    public function invitation(): BelongsTo
    {
        return $this->belongsTo(AccessInvitation::class, 'access_invitation_id');
    }

    /** @return BelongsTo<User, $this> */
    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }
}
