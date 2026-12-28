<?php

namespace BWH\AuthManager\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;

/**
 * One account merged into another (docs/identity-merges.md). `subject` is what applications knew
 * the merged account by; `into_subject` is the kept account's, and follows it if that account is
 * itself merged later.
 */
class IdentityMerge extends Model
{
    protected $guarded = [];

    /** @return HasMany<IdentityMergeClient, $this> */
    public function clients(): HasMany
    {
        return $this->hasMany(IdentityMergeClient::class);
    }

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['user_id' => 'integer', 'into_user_id' => 'integer', 'merged_by' => 'integer', 'merged_at' => 'immutable_datetime'];
    }
}
