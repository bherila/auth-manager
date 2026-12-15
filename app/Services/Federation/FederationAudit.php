<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\DirectoryAdminAuditLogger;
use Illuminate\Http\Request;

/**
 * Audit records for federation configuration and identity links (docs/federation.md, "Audit").
 *
 * Each names the actor, the target and the names of the fields that changed, never their secret
 * values: a provider records its issuer and key, a link its issuer, provider and a SHA-256 of the
 * upstream subject. No client secret, token or upstream claim is ever written here.
 */
final class FederationAudit
{
    public const EVENT_PROVIDER_CREATED = 'identity_provider_created';

    public const EVENT_PROVIDER_UPDATED = 'identity_provider_updated';

    public const EVENT_PROVIDER_DELETED = 'identity_provider_deleted';

    public const EVENT_RULE_CREATED = 'sign_in_rule_created';

    public const EVENT_RULE_UPDATED = 'sign_in_rule_updated';

    public const EVENT_RULE_DELETED = 'sign_in_rule_deleted';

    public const EVENT_EMERGENCY_DESIGNATED = 'emergency_access_designated';

    public const EVENT_EMERGENCY_REMOVED = 'emergency_access_removed';

    public const EVENT_IDENTITY_LINKED = 'linked_identity_bound';

    public const EVENT_IDENTITY_UNLINKED = 'linked_identity_unlinked';

    public function __construct(private readonly DirectoryAdminAuditLogger $people) {}

    /** @param list<string> $changedFields */
    public function provider(Request $request, User $actor, string $event, IdentityProvider $provider, array $changedFields): void
    {
        $this->configuration($request, $actor, $event, [
            'identity_provider_id' => (int) $provider->getKey(),
            'identity_provider_key' => $provider->key,
            'issuer' => $provider->issuer,
            ...($event === self::EVENT_PROVIDER_UPDATED && in_array('enabled', $changedFields, true)
                ? ['enabled' => (bool) $provider->enabled] : []),
            'changed_fields' => $changedFields,
        ]);
    }

    /**
     * @param  list<string>  $changedFields
     * @param  list<string>  $domains
     */
    public function rule(Request $request, User $actor, string $event, SignInRule $rule, IdentityProvider $provider, array $changedFields, array $domains): void
    {
        $this->configuration($request, $actor, $event, [
            'sign_in_rule_id' => (int) $rule->getKey(),
            'identity_provider_id' => (int) $provider->getKey(),
            'identity_provider_key' => $provider->key,
            'domains' => $domains,
            'changed_fields' => $changedFields,
        ]);
    }

    public function emergencyAccess(Request $request, User $actor, User $target, bool $designated): void
    {
        $this->people->record($request, $actor, $target, $designated ? self::EVENT_EMERGENCY_DESIGNATED : self::EVENT_EMERGENCY_REMOVED, [
            'changed_fields' => ['emergency_access'],
        ]);
    }

    /** @param array<string, mixed> $extra */
    public function link(Request $request, User $actor, User $target, string $event, LinkedIdentity $link, array $extra = []): void
    {
        $this->people->record($request, $actor, $target, $event, [
            'linked_identity_id' => (int) $link->getKey(),
            'identity_provider_id' => $link->identity_provider_id,
            'issuer' => $link->issuer,
            'upstream_subject_sha256' => self::subjectHash($link->upstream_subject),
            'linked_by' => $link->linked_by,
            ...$extra,
        ]);
    }

    public static function subjectHash(string $subject): string
    {
        return hash('sha256', $subject);
    }

    /** @param array<string, mixed> $metadata */
    private function configuration(Request $request, User $actor, string $event, array $metadata): void
    {
        AuthAuditLog::create([
            'user_id' => null,
            'acting_user_id' => $actor->getKey(),
            'email' => null,
            'event' => $event,
            'auth_method' => 'admin',
            'succeeded' => true,
            'ip_address' => ClientIp::resolve($request),
            'user_agent' => $request->userAgent(),
            'session_id' => $request->hasSession() ? $request->session()->getId() : null,
            'metadata' => $metadata,
        ]);
    }
}
