<?php

namespace BWH\AuthManager\Models;

use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;

/** One person's standing decision to let one client use one API with these scopes. */
final class ApiConsent extends Model
{
    use HasUuids;

    protected $hidden = ['text_hash'];

    protected function casts(): array
    {
        return [
            'scopes' => 'array',
            'redirects' => 'array',
            'recovery_epoch' => 'integer',
            'first_granted_at' => 'immutable_datetime',
            'last_granted_at' => 'immutable_datetime',
            'last_used_at' => 'immutable_datetime',
            'revoked_at' => 'immutable_datetime',
        ];
    }
}
