<?php

namespace BWH\AuthManager\Models;

use BWH\AuthManager\Services\MinimumSignIn;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\Relations\HasMany;

/**
 * @property int|null $default_invite_allowance
 * @property int|null $invitation_days how long its invitations last; null for the operator's default
 * @property bool $return_expired_invites whether an invitation that expires unaccepted is given back
 * @property string|null $minimum_sign_in the weakest sign-in it accepts, a {@see MinimumSignIn} level; null accepts any
 * @property string|null $minimum_sign_in_on_refresh the level its existing connections must also reach to go on
 */
class RegisteredApplication extends Model
{
    /** Registry key format, shared by the administration form and delegated access configuration. */
    public const KEY_PATTERN = '/^[a-z][a-z0-9-]*$/D';

    public const KEY_MAX_LENGTH = 64;

    protected $fillable = ['key', 'name', 'launch_url', 'icon_url', 'enabled'];

    public function getConnectionName(): ?string
    {
        return $this->connection ?? config('passport.connection');
    }

    protected function casts(): array
    {
        return ['enabled' => 'boolean', 'access_list_enabled_at' => 'immutable_datetime', 'default_invite_allowance' => 'integer',
            'invitation_days' => 'integer', 'return_expired_invites' => 'boolean'];
    }

    public function clients(): BelongsToMany
    {
        return $this->belongsToMany(PassportClient::class, 'registered_application_clients', 'registered_application_id', 'oauth_client_id');
    }

    /** @return HasMany<ApplicationAccessEntry, $this> */
    public function accessEntries(): HasMany
    {
        return $this->hasMany(ApplicationAccessEntry::class, 'registered_application_id');
    }
}
