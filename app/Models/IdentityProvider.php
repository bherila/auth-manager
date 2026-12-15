<?php

namespace BWH\AuthManager\Models;

use BWH\AuthManager\Services\Federation\FederationLimits;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;

/**
 * An upstream identity provider this installation may delegate sign-in to (docs/federation.md).
 *
 * `issuer` is compared byte for byte. The client secret is never stored: `client_secret_reference`
 * names a secret in deployment configuration ({@see FederationLimits}).
 *
 * @property int $id
 * @property string $key
 * @property string $display_name
 * @property string $type
 * @property string $issuer
 * @property string $client_id
 * @property string|null $client_secret_reference
 * @property bool $enabled
 * @property string $callback_issuer_policy
 */
class IdentityProvider extends Model
{
    /** Another Auth Manager instance, through its OAuth identity contract. The only type in release 1. */
    public const TYPE_AUTH_MANAGER = 'auth_manager';

    public const TYPES = [self::TYPE_AUTH_MANAGER];

    /** RFC 9207 `iss` on the upstream's authorization response. */
    public const CALLBACK_ISSUER_POLICIES = ['required', 'advertised', 'when_present'];

    public const KEY_PATTERN = '/\A[a-z][a-z0-9-]{0,63}\z/';

    protected $fillable = ['key', 'display_name', 'type', 'issuer', 'client_id', 'client_secret_reference', 'enabled', 'callback_issuer_policy'];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['enabled' => 'boolean', 'revision' => 'integer', 'tested_at' => 'datetime', 'disabled_at' => 'datetime', 'reenabled_at' => 'datetime'];
    }

    public function getRouteKeyName(): string
    {
        return 'key';
    }

    /** @return HasMany<SignInRule, $this> */
    public function rules(): HasMany
    {
        return $this->hasMany(SignInRule::class);
    }
}
