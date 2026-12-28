<?php

namespace BWH\AuthManager\Models;

use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * An upstream identity (issuer + subject, compared byte for byte) linked to a local account
 * (docs/federation.md). The local subject never changes on link or unlink.
 *
 * Never deleted: unlinking, deleting the account or deleting the provider retires the row, which
 * keeps its issuer + subject pair claimed and resolving to nothing until an explicit new binding.
 *
 * @property int $id
 * @property int|null $user_id
 * @property int|null $former_user_id
 * @property int|null $identity_provider_id
 * @property string $issuer
 * @property string $upstream_subject
 * @property string $linked_by
 * @property CarbonInterface $linked_at
 * @property CarbonInterface|null $last_authenticated_at
 * @property CarbonInterface|null $window_renewed_at
 * @property string $verification_source
 * @property string|null $verified_email
 * @property CarbonInterface|null $retired_at
 * @property string|null $retired_reason
 * @property-read IdentityProvider|null $provider
 */
class LinkedIdentity extends Model
{
    /** Linked interactively by the account owner, after a completed upstream sign-in. */
    public const LINKED_BY_SELF = 'self';

    /** Bound by a provider administrator. */
    public const LINKED_BY_ADMIN = 'admin';

    /** Linked at the first upstream sign-in, under a rule that opted in (AutomaticLinking). */
    public const LINKED_BY_AUTO = 'auto';

    public const VERIFIED_BY_ADMINISTRATOR = 'administrator';

    public const VERIFIED_BY_UPSTREAM_SIGN_IN = 'upstream_sign_in';

    public const RETIRED_UNLINKED = 'unlinked';

    public const RETIRED_ACCOUNT_DELETED = 'account_deleted';

    public const RETIRED_ACCOUNT_MERGED = 'account_merged';

    public const RETIRED_PROVIDER_DELETED = 'provider_deleted';

    /** Bounded at storage and refused beyond, never truncated. */
    public const MAX_SUBJECT_BYTES = 191;

    protected $fillable = [];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return [
            'user_id' => 'integer',
            'former_user_id' => 'integer',
            'identity_provider_id' => 'integer',
            'linked_at' => 'datetime',
            'last_authenticated_at' => 'datetime',
            'window_renewed_at' => 'datetime',
            'outage_verified_at' => 'datetime',
            'retired_at' => 'datetime',
        ];
    }

    /** @return BelongsTo<IdentityProvider, $this> */
    public function provider(): BelongsTo
    {
        return $this->belongsTo(IdentityProvider::class, 'identity_provider_id');
    }

    /** @return BelongsTo<User, $this> */
    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    /**
     * Links that can still resolve to an account.
     *
     * @param  Builder<LinkedIdentity>  $query
     */
    public function scopeActive(Builder $query): void
    {
        $query->whereNull('retired_at')->whereNotNull('user_id')->whereNotNull('identity_provider_id');
    }
}
