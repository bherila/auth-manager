<?php

namespace BWH\AuthManager\Services\Impersonation;

use BWH\AuthManager\Models\ProviderImpersonation;

/**
 * Hands an impersonation from the step that validated it to the OAuth repositories that persist
 * what it produces, within one request: the authorization code it binds while authorizing, and
 * the access token minted from that code while exchanging it. Scoped: it never outlives the
 * request, so nothing here can attach one person's impersonation to another request.
 */
final class ImpersonationTokenContext
{
    private ?ProviderImpersonation $authorizing = null;

    /** @var array<string, ProviderImpersonation> */
    private array $exchanging = [];

    public function authorizing(ProviderImpersonation $impersonation): void
    {
        $this->authorizing = $impersonation;
    }

    /** The impersonation being authorized, when its code is for this subject (the target's row id). */
    public function authorizationFor(string $subject): ?ProviderImpersonation
    {
        return $this->authorizing !== null && (string) $this->authorizing->target_id === $subject ? $this->authorizing : null;
    }

    public function exchanging(string $subject, ProviderImpersonation $impersonation): void
    {
        $this->exchanging[$subject] = $impersonation;
    }

    /** The impersonation whose code is being exchanged for this subject in this request. */
    public function exchangeFor(string $subject): ?ProviderImpersonation
    {
        return $this->exchanging[$subject] ?? null;
    }

    /** Whether any impersonation code is being exchanged in this request. */
    public function exchangingAny(): bool
    {
        return $this->exchanging !== [];
    }
}
