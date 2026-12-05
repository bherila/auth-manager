<?php

namespace BWH\AuthManager\Models;

use BWH\AuthManager\Services\Impersonation\Impersonations;
use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * One provider-issued "view as" sign-in (docs/impersonation.md).
 *
 * `public_id` is the opaque id applications and the audit log see; the row id never leaves the
 * provider, and neither does the launch handle, of which only a SHA-256 is kept. `expires_at`
 * and `launch_expires_at` are Unix seconds. Whether it may still be used is decided by
 * {@see Impersonations::refusal()}, never by this row
 * alone: the people and permissions it names are checked again every time.
 *
 * @property int $id
 * @property string $public_id
 * @property int|null $actor_id
 * @property int $actor_credential_version
 * @property int $target_id
 * @property int $target_credential_version
 * @property int|null $registered_application_id
 * @property string $application
 * @property string $reason
 * @property string $launch_handle_hash
 * @property int $launch_expires_at
 * @property CarbonImmutable|null $launched_at
 * @property string|null $oauth_client_id
 * @property string|null $auth_code_id
 * @property string|null $access_token_id
 * @property int $expires_at
 * @property CarbonImmutable|null $ended_at
 * @property string|null $end_reason
 * @property int|null $ended_by
 * @property CarbonImmutable|null $target_notified_at
 */
class ProviderImpersonation extends Model
{
    /** The application ended it: "Stop viewing as" reached the provider's end-session endpoint. */
    public const END_ENDED = 'ended';

    /** It reached its deadline. */
    public const END_EXPIRED = 'expired';

    /** A provider administrator revoked it from the target's page. */
    public const END_REVOKED = 'revoked';

    protected $table = 'provider_impersonations';

    protected $guarded = ['id'];

    protected $hidden = ['launch_handle_hash'];

    protected function casts(): array
    {
        return [
            'actor_credential_version' => 'integer',
            'target_credential_version' => 'integer',
            'launch_expires_at' => 'integer',
            'expires_at' => 'integer',
            'launched_at' => 'immutable_datetime',
            'ended_at' => 'immutable_datetime',
            'target_notified_at' => 'immutable_datetime',
        ];
    }

    /** @return BelongsTo<User, $this> */
    public function actor(): BelongsTo
    {
        return $this->belongsTo(User::class, 'actor_id');
    }

    /** @return BelongsTo<User, $this> */
    public function target(): BelongsTo
    {
        return $this->belongsTo(User::class, 'target_id');
    }

    /** @return BelongsTo<RegisteredApplication, $this> */
    public function registeredApplication(): BelongsTo
    {
        return $this->belongsTo(RegisteredApplication::class, 'registered_application_id');
    }

    /** Not ended and not past its deadline. Whether it may still be used needs more: see the class. */
    public function open(?int $now = null): bool
    {
        return $this->ended_at === null && $this->expires_at > ($now ?? now()->getTimestamp());
    }

    /** The deadline as an RFC 3339 UTC string, as applications receive it. */
    public function expiresAtIso(): string
    {
        return gmdate('Y-m-d\TH:i:s\Z', $this->expires_at);
    }
}
