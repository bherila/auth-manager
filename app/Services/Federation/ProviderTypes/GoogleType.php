<?php

namespace BWH\AuthManager\Services\Federation\ProviderTypes;

use BWH\Auth\OAuth\OAuthIdentity;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Services\Federation\DomainRouting;
use BWH\AuthManager\Services\Federation\EmailDomains;
use Closure;

/**
 * One Google Workspace organization (docs/federation.md, "Google Workspace").
 *
 * The signed `hd` claim decides who belongs to it. A consumer Google account can have a verified
 * address in the organization's domain, but never `hd`, so the address alone admits nobody.
 */
final class GoogleType implements ProviderType
{
    public const string KEY = 'google';

    public const string ISSUER = 'https://accounts.google.com';

    public const string HOSTED_DOMAIN = 'hosted_domain';

    public function key(): string
    {
        return self::KEY;
    }

    public function label(): string
    {
        return 'Google Workspace';
    }

    public function fields(): array
    {
        return [new ProviderField(
            self::HOSTED_DOMAIN,
            __('Workspace primary domain'),
            help: __('The primary domain in the Google Admin console, in lower case. Only accounts of this Workspace can sign in.'),
            maxLength: EmailDomains::MAX_DOMAIN_LENGTH,
            placeholder: 'example.com',
            rules: [static function (string $attribute, mixed $value, Closure $fail): void {
                if (! is_string($value) || EmailDomains::normalizeDomain($value) !== $value) {
                    $fail(__('Enter one domain in lower case, such as example.com.'));
                }
            }],
        )];
    }

    public function issuerTemplate(): string
    {
        return self::ISSUER;
    }

    /** Google documents `iss` as always returned on its authorization response. */
    public function callbackIssuerPolicy(): string
    {
        return 'required';
    }

    /** Google's published endpoints, fixed here rather than read from the network. */
    public function clientSettings(IdentityProvider $provider): array
    {
        return [
            'scope' => 'openid email profile',
            'authorize_path' => 'https://accounts.google.com/o/oauth2/v2/auth',
            'token_path' => 'https://oauth2.googleapis.com/token',
            'jwks_path' => 'https://www.googleapis.com/oauth2/v3/certs',
            'claims_source' => 'id_token',
            'id_token_signing_alg_values' => ['RS256'],
            // Google has no `prompt=login` and documents no `max_age`. The `auth_time` it returns
            // decides, so an older Google sign-in is refused, never taken as a fresh one.
            'forced_sign_in' => ['prompt' => 'select_account', 'max_age_zero' => true, 'require_auth_time' => true],
        ];
    }

    public function authorizationParameters(IdentityProvider $provider, bool $fresh): array
    {
        return [
            'hd' => $provider->type_settings[self::HOSTED_DOMAIN] ?? '',
            'prompt' => 'select_account',
            // Google sends `auth_time` only when asked like this, and once the client's settings allow it.
            ...($fresh ? ['claims' => '{"id_token":{"auth_time":{"essential":true}}}'] : []),
        ];
    }

    /** Any subject within the common bound: Google promises no more than its length. */
    public function validSubject(string $subject): bool
    {
        return $subject !== '';
    }

    public function subjectFrom(OAuthIdentity $identity): string
    {
        return $identity->subject;
    }

    /** {@see refuse()} has matched `hd` by the time this counts. */
    public function emailVerifiedFrom(OAuthIdentity $identity): bool
    {
        return ($identity->idTokenClaims['email_verified'] ?? null) === true;
    }

    /** With `hd` matched by {@see refuse()}, the organization's own directory assigned the address. */
    public function linksAutomatically(): bool
    {
        return true;
    }

    public function refuse(IdentityProvider $provider, OAuthIdentity $identity, array $entries): ?ProviderRefusal
    {
        $workspace = $provider->type_settings[self::HOSTED_DOMAIN] ?? null;
        $hosted = $identity->idTokenClaims['hd'] ?? null;
        if (! is_string($workspace) || ! is_string($hosted) || strtolower($hosted) !== $workspace) {
            return new ProviderRefusal(
                'Federated sign-in used an account outside the Google Workspace',
                __("That isn't a :workspace Google account. Start again and choose your work or school account.", ['workspace' => $workspace]),
            );
        }
        if (DomainRouting::match($identity->email, $entries) === null) {
            return new ProviderRefusal(
                'Federated sign-in returned an address the rule does not name',
                __("That Google account's email address isn't one that signs in here. Ask an administrator."),
            );
        }

        return null;
    }
}
