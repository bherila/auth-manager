<?php

namespace BWH\AuthManager\Services\Federation\ProviderTypes;

use BWH\Auth\OAuth\OAuthIdentity;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Support\ProviderSubjects;

/** Another Auth Manager instance, through its OAuth identity contract. */
final class AuthManagerType implements ProviderType
{
    /** Its identity contract and nothing else. */
    private const string SCOPE = 'identity:read';

    private const string IDENTITY_PATH = '/api/oauth/user';

    public function key(): string
    {
        return IdentityProvider::TYPE_AUTH_MANAGER;
    }

    public function label(): string
    {
        return 'Auth Manager';
    }

    public function fields(): array
    {
        return [];
    }

    public function issuerTemplate(): ?string
    {
        return null;
    }

    public function callbackIssuerPolicy(): ?string
    {
        return null;
    }

    public function clientSettings(IdentityProvider $provider): array
    {
        return ['scope' => self::SCOPE, 'identity_path' => self::IDENTITY_PATH];
    }

    /** Tells the upstream instance it is one hop already, so it does not start another. */
    public function authorizationParameters(IdentityProvider $provider, bool $fresh): array
    {
        return ['auth_manager_federation' => '1'];
    }

    /** Another instance issues subjects as this one does (docs/identity-subjects.md). */
    public function validSubject(string $subject): bool
    {
        return ProviderSubjects::valid($subject);
    }

    public function subjectFrom(OAuthIdentity $identity): string
    {
        return $identity->subject;
    }

    public function emailVerifiedFrom(OAuthIdentity $identity): bool
    {
        return $identity->emailVerified === true;
    }

    /** Its accounts are linked by an administrator or by their owner. */
    public function linksAutomatically(): bool
    {
        return false;
    }

    /** One hop only: an upstream session that was itself federated is refused. */
    public function refuse(IdentityProvider $provider, OAuthIdentity $identity, array $entries): ?ProviderRefusal
    {
        return in_array(AuthenticationContext::AMR_FEDERATED, $identity->amr, true)
            ? new ProviderRefusal('Federated sign-in returned an unusable identity')
            : null;
    }
}
