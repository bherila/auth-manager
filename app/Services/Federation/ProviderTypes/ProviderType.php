<?php

namespace BWH\AuthManager\Services\Federation\ProviderTypes;

use BWH\Auth\OAuth\OAuthIdentity;
use BWH\AuthManager\Models\IdentityProvider;

/**
 * What differs between kinds of upstream identity provider (docs/federation.md, "Provider types").
 *
 * An adapter is stateless and only answers questions about its type. The flow, its `state`, PKCE,
 * the issuer comparison, linking, rules and audit are the same for every type and stay outside it.
 */
interface ProviderType
{
    /** The stored `identity_providers.type`. */
    public function key(): string;

    /** The name administrators see. */
    public function label(): string;

    /**
     * The type's values in `type_settings`, as the administrator's form shows and validates them.
     *
     * @return list<ProviderField>
     */
    public function fields(): array;

    /**
     * The one issuer a provider of this type can have, with `{name}` standing for one of its
     * settings, or null when the administrator enters it.
     */
    public function issuerTemplate(): ?string;

    /** The one RFC 9207 policy that fits this type's upstream, or null when the administrator chooses. */
    public function callbackIssuerPolicy(): ?string;

    /**
     * The settings auth-laravel's named-server client needs beyond the provider's own issuer,
     * client and callback: the scopes, where the claims come from, and how a forced sign-in is asked for.
     *
     * @return array<string, mixed>
     */
    public function clientSettings(IdentityProvider $provider): array;

    /**
     * Extra query parameters for the authorization request. Hints only: nothing may rely on the
     * upstream having honoured one.
     *
     * @param  bool  $fresh  whether the sign-in must prove when the person last authenticated
     * @return array<string, string>
     */
    public function authorizationParameters(IdentityProvider $provider, bool $fresh): array;

    /** Whether a subject can belong to an upstream of this type. Refused when invalid, never altered. */
    public function validSubject(string $subject): bool;

    /** The stable upstream subject to link, checked by {@see validSubject()} before it is used. */
    public function subjectFrom(OAuthIdentity $identity): string;

    /** Whether the upstream positively proved the address it returned. Linking evidence only. */
    public function emailVerifiedFrom(OAuthIdentity $identity): bool;

    /**
     * Whether the upstream controls the addresses it proves, so that a rule may link one of its
     * identities to the local account holding that address (docs/federation.md, "Automatic linking").
     */
    public function linksAutomatically(): bool;

    /**
     * Why a validated upstream identity still cannot sign in here, or null.
     *
     * @param  list<string>  $entries  the normalized domains and addresses the flow's sign-in rule routes
     */
    public function refuse(IdentityProvider $provider, OAuthIdentity $identity, array $entries): ?ProviderRefusal;
}
