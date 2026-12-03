<?php

namespace BWH\AuthManager\Models;

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Model;

/**
 * One person's redemption of one invite code, written once: the first time they redeem it, signed
 * in or by accepting the invitation it sent them. A code's `uses` is the number of these.
 *
 * @property int $id
 * @property int $application_invite_code_id
 * @property int $user_id
 * @property CarbonImmutable $redeemed_at
 */
class ApplicationInviteCodeRedemption extends Model
{
    public $timestamps = false;

    protected $fillable = ['application_invite_code_id', 'user_id', 'redeemed_at'];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return [
            'application_invite_code_id' => 'integer',
            'user_id' => 'integer',
            'redeemed_at' => 'immutable_datetime',
        ];
    }
}
