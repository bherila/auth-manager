<?php

namespace BWH\AuthManager\Models;

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Model;

/**
 * How many more invitations one person may send to an application with an active access list,
 * and until when. Set by an administrator, or created from the application's
 * `default_invite_allowance` at the person's first invitation.
 *
 * @property int $id
 * @property int $registered_application_id
 * @property int $subject
 * @property int $remaining
 * @property CarbonImmutable|null $expires_at
 * @property int|null $issued_by
 */
class ApplicationInviteAllowance extends Model
{
    protected $fillable = ['registered_application_id', 'subject', 'remaining', 'expires_at', 'issued_by'];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return [
            'registered_application_id' => 'integer',
            'subject' => 'integer',
            'remaining' => 'integer',
            'expires_at' => 'immutable_datetime',
            'issued_by' => 'integer',
        ];
    }

    public function expired(): bool
    {
        return $this->expires_at !== null && $this->expires_at->isPast();
    }
}
