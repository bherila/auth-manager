<?php

namespace BWH\AuthManager\Models;

use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * A provider administrator designated for emergency access (docs/federation.md): kept local-only,
 * never linked to an upstream identity and never covered by a sign-in rule.
 *
 * @property int $id
 * @property int $user_id
 * @property int|null $designated_by
 * @property CarbonInterface $designated_at
 */
class EmergencyAccessDesignation extends Model
{
    protected $fillable = ['user_id', 'designated_by', 'designated_at'];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['user_id' => 'integer', 'designated_by' => 'integer', 'designated_at' => 'datetime'];
    }

    /** @return BelongsTo<User, $this> */
    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }
}
