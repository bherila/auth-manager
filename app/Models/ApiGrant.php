<?php

namespace BWH\AuthManager\Models;

use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;

final class ApiGrant extends Model
{
    use HasUuids;

    protected $hidden = ['code_hash', 'access_hash', 'refresh_hash', 'challenge', 'authentication', 'redirect_uri'];

    protected function casts(): array
    {
        return [
            'authentication' => 'array',
            'scopes' => 'array',
            'credential_version' => 'integer',
            'recovery_epoch' => 'integer',
            'expires_at' => 'immutable_datetime',
        ];
    }

    /**
     * The scopes this grant carries. Grants made before consent records carried only the connection scope.
     *
     * @return list<string>
     */
    public function grantedScopes(): array
    {
        return $this->scopes ?? ['mcp:use'];
    }
}
