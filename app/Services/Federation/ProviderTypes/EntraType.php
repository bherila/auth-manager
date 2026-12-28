<?php

namespace BWH\AuthManager\Services\Federation\ProviderTypes;

use BWH\Auth\OAuth\OAuthIdentity;
use BWH\AuthManager\Models\IdentityProvider;
use Closure;

/**
 * One Microsoft Entra ID tenant (docs/federation.md, "Microsoft Entra ID").
 *
 * People are keyed by `oid` within the tenant. Entra's `sub` differs per app registration, so links
 * built on it would be lost with the registration. `email` and `preferred_username` can be changed
 * and are never evidence of who someone is.
 */
final class EntraType implements ProviderType
{
    public const string KEY = 'entra';

    public const string TENANT_ID = 'tenant_id';

    private const string AUTHORITY = 'https://login.microsoftonline.com/';

    private const string GUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';

    /** The tenant every personal Microsoft account belongs to. */
    private const string CONSUMER_TENANT = '9188040d-6c67-4c5b-b112-36a304b66dad';

    public function key(): string
    {
        return self::KEY;
    }

    public function label(): string
    {
        return 'Microsoft Entra ID';
    }

    public function fields(): array
    {
        return [
            new ProviderField(
                self::TENANT_ID,
                __('Directory (tenant) ID'),
                help: __('From the app registration\'s overview, in lower case. Shared tenants such as common are not supported.'),
                maxLength: 36,
                placeholder: '00000000-0000-0000-0000-000000000000',
                rules: [static function (string $attribute, mixed $value, Closure $fail): void {
                    if (! is_string($value) || preg_match('/\A'.self::GUID.'\z/', $value) !== 1) {
                        $fail(__('Enter the directory (tenant) ID in lower case, such as 00000000-0000-0000-0000-000000000000.'));
                    } elseif ($value === self::CONSUMER_TENANT) {
                        $fail(__('This is the tenant of personal Microsoft accounts. Enter your organization\'s directory (tenant) ID.'));
                    }
                }],
            ),
            new ProviderField(
                ProviderTypes::SECRET_EXPIRES_ON,
                __('Client secret expires on'),
                help: __('Shown next to the secret in Entra. Security contacts are emailed from 30 days before.'),
                required: false,
                maxLength: 10,
                rules: ['date_format:Y-m-d'],
                input: 'date',
            ),
        ];
    }

    public function issuerTemplate(): string
    {
        return self::AUTHORITY.'{'.self::TENANT_ID.'}/v2.0';
    }

    /** Entra does not advertise `iss` on its authorization response; a present one is compared. */
    public function callbackIssuerPolicy(): string
    {
        return 'when_present';
    }

    /** The tenant's documented endpoints, fixed here rather than read from the network. */
    public function clientSettings(IdentityProvider $provider): array
    {
        $tenant = self::AUTHORITY.($provider->type_settings[self::TENANT_ID] ?? '');

        return [
            'scope' => 'openid email profile',
            'authorize_path' => $tenant.'/oauth2/v2.0/authorize',
            'token_path' => $tenant.'/oauth2/v2.0/token',
            'jwks_path' => $tenant.'/discovery/v2.0/keys',
            'claims_source' => 'id_token',
            'id_token_signing_alg_values' => ['RS256'],
            // `auth_time` is an optional claim: the app registration must add it.
            'forced_sign_in' => ['prompt' => 'login', 'max_age_zero' => false, 'require_auth_time' => true],
        ];
    }

    public function authorizationParameters(IdentityProvider $provider, bool $fresh): array
    {
        return [];
    }

    public function validSubject(string $subject): bool
    {
        return preg_match('/\A'.self::GUID.'\z/', $subject) === 1;
    }

    /** The user's object ID, or an empty and so invalid subject when the token has none. */
    public function subjectFrom(OAuthIdentity $identity): string
    {
        $oid = $identity->idTokenClaims['oid'] ?? null;

        return is_string($oid) ? $oid : '';
    }

    /** Only the optional claim that says the address's domain owner was verified, never `email` alone. */
    public function emailVerifiedFrom(OAuthIdentity $identity): bool
    {
        return ($identity->idTokenClaims['xms_edov'] ?? null) === true;
    }

    public function linksAutomatically(): bool
    {
        return false;
    }

    public function refuse(IdentityProvider $provider, OAuthIdentity $identity, array $entries): ?ProviderRefusal
    {
        $tenant = $provider->type_settings[self::TENANT_ID] ?? null;
        $claims = $identity->idTokenClaims;
        if (! is_string($tenant) || ($claims['tid'] ?? null) !== $tenant) {
            return new ProviderRefusal('Federated sign-in used an account outside the Entra tenant');
        }

        // `idp` names where a person's account lives when that is not this tenant; `acct` is 1 for a guest.
        $home = $claims['idp'] ?? null;
        $guest = ($home !== null && ! in_array($home, [$provider->issuer, 'https://sts.windows.net/'.$tenant.'/'], true))
            || ! in_array($claims['acct'] ?? 0, [0, '0'], true);

        return $guest ? new ProviderRefusal(
            'Federated sign-in used an Entra guest account',
            __("Guest accounts can't sign in through :provider. Use an account that belongs to the organization.", ['provider' => $provider->display_name]),
        ) : null;
    }
}
