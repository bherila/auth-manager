<?php

namespace BWH\AuthManager\Models;

use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Model;

/**
 * How and when a person first gained access to an application with an active access list, and
 * who invited them. Written once by {@see ApplicationAccessLists} and never changed, so a later
 * entry cannot rewrite how someone came in.
 *
 * `source` is the deciding entry's source for a person entry (`invitation`, `registration`,
 * `administrator`, ...), or the principal that admitted them (`group`, `administrators`,
 * `all_users`, `everyone`).
 *
 * @property int $id
 * @property int $registered_application_id
 * @property int $subject
 * @property string $source
 * @property string|null $source_id
 * @property int|null $invited_by
 * @property CarbonImmutable $admitted_at
 */
class ApplicationAdmission extends Model
{
    public const SOURCE_GROUP = 'group';

    protected $fillable = ['registered_application_id', 'subject', 'source', 'source_id', 'invited_by', 'admitted_at'];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return [
            'registered_application_id' => 'integer',
            'subject' => 'integer',
            'invited_by' => 'integer',
            'admitted_at' => 'immutable_datetime',
        ];
    }
}
