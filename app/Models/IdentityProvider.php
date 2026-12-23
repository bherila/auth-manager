<?php

namespace BWH\AuthManager\Models;

use BWH\AuthManager\Services\Federation\Connect\InstanceConnections;
use BWH\AuthManager\Services\Federation\FederationLimits;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderTypes;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;

/**
 * An upstream identity provider this installation may delegate sign-in to (docs/federation.md).
 *
 * `issuer` is compared byte for byte. `client_secret_reference` names a secret in deployment
 * configuration ({@see FederationLimits}). Only a provider made by connecting two Auth Manager
 * instances ({@see InstanceConnections}) stores its secret, encrypted in `client_secret`; it is
 * never fillable, serialized, audited or archived. `type_settings` holds only what the provider's
 * type declares ({@see ProviderTypes}), never a secret.
 *
 * @property int $id
 * @property string $key
 * @property string $display_name
 * @property string $type
 * @property string $issuer
 * @property string $client_id
 * @property string|null $client_secret_reference
 * @property string|null $client_secret Read through {@see FederationLimits::clientSecret()}
 * @property bool $enabled
 * @property string $callback_issuer_policy
 * @property array<string, string>|null $type_settings
 */
class IdentityProvider extends Model
{
    /** Another Auth Manager instance, through its OAuth identity contract. */
    public const TYPE_AUTH_MANAGER = 'auth_manager';

    /** RFC 9207 `iss` on the upstream's authorization response. */
    public const CALLBACK_ISSUER_POLICIES = ['required', 'advertised', 'when_present'];

    public const KEY_PATTERN = '/\A[a-z][a-z0-9-]{0,63}\z/';

    protected $fillable = ['key', 'display_name', 'type', 'issuer', 'client_id', 'client_secret_reference', 'enabled', 'callback_issuer_policy', 'type_settings'];

    protected $hidden = ['client_secret'];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['enabled' => 'boolean', 'client_secret' => 'encrypted', 'type_settings' => 'array', 'revision' => 'integer', 'tested_at' => 'datetime', 'disabled_at' => 'datetime', 'reenabled_at' => 'datetime'];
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
