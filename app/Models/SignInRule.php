<?php

namespace BWH\AuthManager\Models;

use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

/**
 * Routes the email addresses it applies to, whole domains or single addresses, to an upstream
 * provider (docs/federation.md). Routing only: admission and authorization are decided as before.
 *
 * @property int $id
 * @property int $identity_provider_id
 * @property bool $enabled
 * @property string $mode
 * @property string $upstream_prompt
 * @property string $fallback_mode
 * @property list<string>|null $fallback_methods
 * @property int $refresh_window_days
 * @property bool $automatic_linking
 * @property-read IdentityProvider $provider
 */
class SignInRule extends Model
{
    public const MODE_PREFERRED = 'preferred';

    public const MODE_REQUIRED = 'required';

    public const MODES = [self::MODE_PREFERRED, self::MODE_REQUIRED];

    /** A mode earlier releases stored, which always behaved as `preferred`. */
    private const LEGACY_MODE_OPTIONAL = 'optional';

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

    /** The most domains and addresses one rule may claim. */
    public const MAX_ENTRIES = 50;

    protected $fillable = ['identity_provider_id', 'enabled', 'mode', 'upstream_prompt', 'fallback_mode', 'fallback_methods', 'refresh_window_days', 'automatic_linking'];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['revision' => 'integer', 'enabled' => 'boolean', 'fallback_methods' => 'array', 'refresh_window_days' => 'integer', 'automatic_linking' => 'boolean', 'identity_provider_id' => 'integer'];
    }

    /** A mode as this release names it: `optional`, from an earlier release or its archive, is `preferred`. */
    public static function currentMode(string $mode): string
    {
        return $mode === self::LEGACY_MODE_OPTIONAL ? self::MODE_PREFERRED : $mode;
    }

    /** @return Attribute<string, string> */
    protected function mode(): Attribute
    {
        return Attribute::get(static fn (?string $mode): ?string => $mode === null ? null : self::currentMode($mode));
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

    /** @return list<string> the domains and addresses the rule claims, normalized */
    public function appliesTo(): array
    {
        return $this->domains->map(static fn (SignInRuleDomain $row): string => $row->domain)->values()->all();
    }
}
