<?php

namespace BWH\AuthManager\Models;

use BWH\AuthManager\Services\Invitations\InvitationGroups;
use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\HasOne;
use Illuminate\Validation\ValidationException;

/**
 * An invitation to one application, for one email address, with the access to apply on acceptance.
 *
 * `requesting_client_id` is set when the application requested it for itself (an admission
 * invitation: no roles, admitting only to that client); null for one sent from the provider's pages.
 * `invite_code_id` is set when an invite code minted it: no roles, emailed only to its address.
 * `registration` is set for a sign-up link someone asked for themselves: no inviter, no roles, no
 * code, emailed only to its address.
 *
 * The token is never stored: {@see hashToken()} is what `token_hash` holds. Status is derived, so an
 * expired invitation needs no job to mark it.
 *
 * `access_group_ids` are the access groups the person joins on acceptance, `groups_chosen_by` the
 * administrator who chose them last, and `groups_outcome` what became of each
 * ({@see InvitationGroups}).
 *
 * `allowance_subject` is who paid for it from their invite allowance; `allowance_settled_at` is set
 * once that has been given back or no longer can be, and at once when nobody paid. Neither is set on
 * an invitation from a release that did not record them.
 *
 * @property list<int>|null $access_group_ids
 * @property int|null $groups_chosen_by
 * @property int|null $groups_chooser_credential_version
 * @property list<array{id: int, outcome: string}>|null $groups_outcome
 * @property int|null $allowance_subject
 * @property CarbonImmutable|null $allowance_expires_at
 * @property CarbonImmutable|null $allowance_settled_at
 * @property array{application_admin: bool, workspaces: list<array{id: string, role: string}>} $access
 */
class AccessInvitation extends Model
{
    public const STATUS_PENDING = 'pending';

    public const STATUS_EXPIRED = 'expired';

    public const STATUS_REVOKED = 'revoked';

    public const STATUS_ACCEPTED = 'accepted';

    public const ROLES_APPLIED = 'applied';

    public const ROLES_NOT_APPLIED = 'not_applied';

    /** The application did not confirm a write that was sent: it may or may not have happened. */
    public const ROLES_UNKNOWN = 'unknown';

    protected $guarded = ['id'];

    protected $hidden = ['token_hash'];

    protected function casts(): array
    {
        return [
            'access' => 'array',
            'access_group_ids' => 'array',
            'groups_chosen_by' => 'integer',
            'groups_chooser_credential_version' => 'integer',
            'groups_outcome' => 'array',
            'expires_at' => 'datetime',
            'last_sent_at' => 'datetime',
            'revoked_at' => 'datetime',
            'accepted_at' => 'datetime',
            'roles_checked_at' => 'datetime',
            'send_count' => 'integer',
            'inviter_credential_version' => 'integer',
            'invite_code_id' => 'integer',
            'link_handed_over' => 'boolean',
            'registration' => 'boolean',
            'allowance_subject' => 'integer',
            'allowance_expires_at' => 'immutable_datetime',
            'allowance_settled_at' => 'immutable_datetime',
            'verification_attempts' => 'integer',
            'verification_send_count' => 'integer',
        ];
    }

    public static function hashToken(string $token): string
    {
        return hash('sha256', $token);
    }

    /**
     * The unique key a pending invitation holds for its application and normalized address, and for
     * an application's own invitation, also its requesting client: one pending per path.
     */
    public static function pendingKey(string $application, string $emailNormalized, ?string $requestingClientId = null): string
    {
        return hash('sha256', $application."\0".$emailNormalized.($requestingClientId === null ? '' : "\0client\0".$requestingClientId));
    }

    /** The pending key of an invitation an invite code minted: one pending per code and address. */
    public static function codePendingKey(string $application, string $emailNormalized, int $inviteCodeId): string
    {
        return hash('sha256', $application."\0".$emailNormalized."\0code\0".$inviteCodeId);
    }

    /** The pending key of a sign-up link: one pending per application and address. */
    public static function registrationPendingKey(string $application, string $emailNormalized): string
    {
        return hash('sha256', $application."\0".$emailNormalized."\0registration");
    }

    /** A sign-up link its recipient asked for, at the provider's sign-up page. */
    public function forRegistration(): bool
    {
        return $this->registration === true;
    }

    /** Minted by an invite code its recipient redeemed. */
    public function fromCode(): bool
    {
        return $this->invite_code_id !== null;
    }

    /** @return list<int> the access groups the person joins on acceptance */
    public function groupIds(): array
    {
        return array_map(intval(...), $this->access_group_ids ?? []);
    }

    /**
     * What an edit of the access, or of the groups, was made against: one made against anything else is
     * refused, so nobody undoes a change they have not seen. They are separate so that a manager who
     * may not know about the groups is not handed a hash of them.
     *
     * @param  'access'|'groups'  $part
     */
    public function revision(string $part): string
    {
        return hash('sha256', json_encode([$part, $part === 'groups' ? $this->groupIds() : $this->access], JSON_THROW_ON_ERROR));
    }

    /**
     * Refuse an edit of an invitation that is over, or that changed since the editor read it. Call it
     * holding the invitation's lock.
     *
     * @param  'access'|'groups'  $part
     *
     * @throws ValidationException
     */
    public function assertEditable(string $part, string $revision): void
    {
        if (! $this->isPending()) {
            throw ValidationException::withMessages(['invitation' => __('Only a pending invitation can be changed.')]);
        }
        if (! hash_equals($this->revision($part), $revision)) {
            throw ValidationException::withMessages(['invitation' => __('This invitation changed since you opened it. Reload the page and try again.')]);
        }
    }

    /** Requested by an application for itself, through its own client, rather than from these pages. */
    public function requestedByApplication(): bool
    {
        return $this->requesting_client_id !== null;
    }

    /** A code for the invited address has been sent and can still be entered. */
    public function verificationCodeLive(): bool
    {
        return $this->acceptanceCodes()->whereNull('consumed_at')->where('expires_at', '>', now())
            ->where('address_hash', InvitationAcceptanceCode::addressHash($this->email_normalized))->exists();
    }

    /** @return HasMany<InvitationAcceptanceCode, $this> */
    public function acceptanceCodes(): HasMany
    {
        return $this->hasMany(InvitationAcceptanceCode::class);
    }

    public static function normalizeEmail(string $email): string
    {
        return mb_strtolower(trim($email));
    }

    public function status(): string
    {
        return match (true) {
            $this->accepted_at !== null => self::STATUS_ACCEPTED,
            $this->revoked_at !== null => self::STATUS_REVOKED,
            $this->expires_at->isPast() => self::STATUS_EXPIRED,
            default => self::STATUS_PENDING,
        };
    }

    public function isPending(): bool
    {
        return $this->status() === self::STATUS_PENDING;
    }

    /**
     * Which invitations an actor may see, revoke or resend, by the application's own scope: one that
     * reports this actor as an application administrator (actor-scoped `controls.application_admin`)
     * sees them all; anyone else, such as a workspace-scoped administrator, only those they sent or
     * last resent. The provider cannot tell which workspaces another manager may see, so it never
     * shows someone else's recipients or stored roles to them.
     *
     * @param  Builder<AccessInvitation>  $query
     */
    public function scopeVisibleTo(Builder $query, User $actor, array $capabilities): void
    {
        if (! self::applicationWide($capabilities)) {
            $query->where('inviter_id', $actor->getKey());
        }
    }

    public function isVisibleTo(User $actor, array $capabilities): bool
    {
        return self::applicationWide($capabilities) || $this->inviter_id === $actor->getKey();
    }

    private static function applicationWide(array $capabilities): bool
    {
        return ($capabilities['controls']['application_admin'] ?? false) === true;
    }

    /** @return HasMany<OutboundMailMessage, $this> */
    public function mailMessages(): HasMany
    {
        return $this->hasMany(OutboundMailMessage::class);
    }

    /**
     * The newest message sent about this invitation, of any kind: what its delivery state is now. A
     * resend replaces it, so an earlier bounce stops counting once the invitation is sent again.
     *
     * @return HasOne<OutboundMailMessage, $this>
     */
    public function latestMail(): HasOne
    {
        return $this->hasOne(OutboundMailMessage::class)->latestOfMany();
    }

    /** @return BelongsTo<User, $this> */
    public function inviter(): BelongsTo
    {
        return $this->belongsTo(User::class, 'inviter_id')->withTrashed();
    }

    /** @return BelongsTo<User, $this> */
    public function groupsChooser(): BelongsTo
    {
        return $this->belongsTo(User::class, 'groups_chosen_by')->withTrashed();
    }
}
