<?php

namespace BWH\AuthManager\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\Relations\HasMany;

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
        return ['enabled' => 'boolean', 'access_list_enabled_at' => 'immutable_datetime', 'default_invite_allowance' => 'integer'];
    }

    /** Whether the application's access list decides who may sign in (docs/application-access-lists.md). */
    public function hasActiveAccessList(): bool
    {
        return $this->access_list_enabled_at !== null;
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
