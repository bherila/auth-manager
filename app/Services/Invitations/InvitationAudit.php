<?php

namespace BWH\AuthManager\Services\Invitations;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\User;
use Illuminate\Http\Request;

/**
 * Provider audit rows for invitations.
 *
 * Rows name the invitation by id, never the recipient's address: the invitation row holds that, and
 * goes when the recipient's identity is purged. `user_id` is the person who accepted, once there is
 * one, so a purge clears that row's email as it does for every other audit row.
 */
final class InvitationAudit
{
    public const CREATED = 'access_invitation_created';

    public const SENT = 'access_invitation_sent';

    /** The link was shown to the inviter because the email could not be sent. */
    public const LINK_SHOWN = 'access_invitation_link_shown';

    public const RESENT = 'access_invitation_resent';

    public const REVOKED = 'access_invitation_revoked';

    public const ACCEPTED = 'access_invitation_accepted';

    /** A one-time code for the invited address was emailed, or refused (`reason`), before an account is created. */
    public const CODE_SENT = 'access_invitation_code_sent';

    /** A code entered to create an account was not accepted (`reason`). */
    public const CODE_REJECTED = 'access_invitation_code_rejected';

    public const ROLES_APPLIED = 'access_invitation_roles_applied';

    public const ROLES_NOT_APPLIED = 'access_invitation_roles_not_applied';

    /** What a pending invitation gives was changed; whoever changed it is now its inviter. */
    public const ACCESS_CHANGED = 'access_invitation_access_changed';

    /** An administrator changed the groups of a pending invitation, whoever sent it. */
    public const GROUPS_CHANGED = 'access_invitation_groups_changed';

    /** The person is in every group chosen for them. */
    public const GROUPS_JOINED = 'access_invitation_groups_joined';

    /** The person was not put in at least one of the groups; `access_groups` says why, by group id. */
    public const GROUPS_NOT_JOINED = 'access_invitation_groups_not_joined';

    /**
     * @param  array<string, mixed>  $metadata
     */
    public function record(string $event, AccessInvitation $invitation, ?Request $request, ?User $actor, ?User $person = null, bool $succeeded = true, array $metadata = []): void
    {
        AuthAuditLog::create([
            'user_id' => $person?->getKey(),
            'acting_user_id' => $actor?->getKey(),
            'email' => $person?->email,
            'event' => $event,
            'auth_method' => 'invitation',
            'succeeded' => $succeeded,
            'ip_address' => $request !== null ? ClientIp::resolve($request) : null,
            'user_agent' => $request?->userAgent(),
            'session_id' => $request !== null && $request->hasSession() ? $request->session()->getId() : null,
            'metadata' => ['invitation_id' => $invitation->getKey(), 'application' => $invitation->application, ...$metadata],
        ]);
    }
}
