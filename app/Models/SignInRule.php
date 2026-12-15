<?php

namespace BWH\AuthManager\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

/**
 * Routes the email addresses of one domain and its explicit aliases to an upstream provider
 * (docs/federation.md). Routing only: admission and authorization are decided as before.
 *
 * @property int $id
 * @property int $identity_provider_id
 * @property bool $enabled
 * @property string $mode
 * @property string $upstream_prompt
 * @property string $fallback_mode
 * @property list<string>|null $fallback_methods
 * @property int $refresh_window_days
 * @property-read IdentityProvider $provider
 */
class SignInRule extends Model
{
    public const MODE_OPTIONAL = 'optional';

    public const MODE_PREFERRED = 'preferred';

    public const MODE_REQUIRED = 'required';

    public const MODES = [self::MODE_OPTIONAL, self::MODE_PREFERRED, self::MODE_REQUIRED];

    /** Redirect upstream straight after the address is submitted, or show a confirmation screen first. */
    public const UPSTREAM_PROMPTS = ['redirect', 'confirm'];

    public const FALLBACK_ALWAYS = 'always';

    public const FALLBACK_PROVIDER_DISABLED = 'provider_disabled';

    public const FALLBACK_NEVER = 'never';

    public const FALLBACK_MODES = [self::FALLBACK_ALWAYS, self::FALLBACK_PROVIDER_DISABLED, self::FALLBACK_NEVER];

    public const FALLBACK_PASSKEY = 'passkey';

    public const FALLBACK_EMAIL_CODE = 'email_code';

    public const FALLBACK_METHODS = [self::FALLBACK_PASSKEY, self::FALLBACK_EMAIL_CODE];

    public const REFRESH_WINDOW_DEFAULT_DAYS = 7;

    public const REFRESH_WINDOW_MAX_DAYS = 90;

    /** The most domains, its own and aliases, one rule may claim. */
    public const MAX_DOMAINS = 50;

    protected $fillable = ['identity_provider_id', 'enabled', 'mode', 'upstream_prompt', 'fallback_mode', 'fallback_methods', 'refresh_window_days'];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['revision' => 'integer', 'enabled' => 'boolean', 'fallback_methods' => 'array', 'refresh_window_days' => 'integer', 'identity_provider_id' => 'integer'];
    }

    /** @return BelongsTo<IdentityProvider, $this> */
    public function provider(): BelongsTo
    {
        return $this->belongsTo(IdentityProvider::class, 'identity_provider_id');
    }

    /** @return HasMany<SignInRuleDomain, $this> */
    public function domains(): HasMany
    {
        return $this->hasMany(SignInRuleDomain::class)->orderBy('alias')->orderBy('domain');
    }
}
