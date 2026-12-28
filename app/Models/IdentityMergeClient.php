<?php

namespace BWH\AuthManager\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/** An application that has to move a merged person's records, and when it said it had. */
class IdentityMergeClient extends Model
{
    protected $guarded = [];

    /** @return BelongsTo<IdentityMerge, $this> */
    public function merge(): BelongsTo
    {
        return $this->belongsTo(IdentityMerge::class, 'identity_merge_id');
    }

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['acknowledged_at' => 'immutable_datetime'];
    }
}
