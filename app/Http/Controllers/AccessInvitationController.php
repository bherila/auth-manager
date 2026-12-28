<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\Auth\OAuth\DelegatedAccess\DelegatedAccessException;
use BWH\Auth\OAuth\DelegatedAccess\DelegatedContract;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\DelegatedAccess\DelegatedAccessTransport;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use BWH\AuthManager\Services\Invitations\InvitationGroups;
use BWH\AuthManager\Services\Invitations\IssuedInvitation;
use BWH\AuthManager\Support\DelegatedAccessApplications;
use BWH\AuthManager\Support\DelegatedAccessPermissions;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Validation\ValidationException;

/**
 * Invite someone by email to an application, from its access page; change, resend or revoke an invitation.
 *
 * Inviting, changing and resending need `invite_roles` and `manage` on the application's access list and everything
 * a write needs (a current grant, writes enabled for it, a recent confirmation). Revoking needs the
 * permissions only: it removes access that was never used. The access an invitation carries is
 * chosen explicitly from what the application advertises, and only an application that advertises
 * provisioning can be offered at all, since acceptance may have to create the account there. A
 * provider administrator may also choose access groups ({@see InvitationGroups}).
 */
class AccessInvitationController extends Controller
{
    /** @i18n */
    public const SENT_NOTICE = 'Invitation sent.';

    /** @i18n */
    public const MAIL_UNCONFIGURED = 'Email is not configured to deliver on this provider, so invitations cannot be sent. An operator must configure a mailer first.';

    public function __construct(
        private readonly DelegatedAccessTransport $transport,
        private readonly DelegatedAccessPermissions $permissions,
        private readonly AccessInvitationService $invitations,
    ) {}

    public function store(Request $request, string $application): RedirectResponse
    {
        $this->authorizeInvite($request, $application);
        $back = route('auth-manager.applications.access', ['application' => $application]);
        $capabilities = $this->transport->send($request, $application, ['operation' => 'capabilities']);
        if (($capabilities['controls']['provisioning'] ?? false) !== true) {
            throw ValidationException::withMessages(['invitation' => __('The application does not accept new accounts from this provider, so it cannot be offered in an invitation.')])->redirectTo($back);
        }
        [$access, $input] = $this->chosenAccess($request, $capabilities, $back, [
            'email' => ['required', 'string', 'email', 'max:255'], ...InvitationGroups::RULES,
        ]);
        $registration = RegisteredApplication::query()->where('key', $application)->where('enabled', true)->firstOrFail();

        return $this->issued($back, $this->invitations->create($request, $request->user(), $registration, $input['email'], $access,
            groupIds: array_map(intval(...), $input['groups'] ?? [])));
    }

    /** Change the access a pending invitation gives, keeping its link. Everything inviting needs, except email. */
    public function update(Request $request, string $application, AccessInvitation $invitation): RedirectResponse
    {
        // Neither an application's own invitation nor one from a code or sign-up link carries roles.
        abort_if($invitation->application !== $application || $invitation->requestedByApplication() || $invitation->fromCode() || $invitation->forRegistration(), 404);
        $this->authorizeInvite($request, $application, sends: false);
        $back = route('auth-manager.applications.access', ['application' => $application]);
        $capabilities = $this->transport->send($request, $application, ['operation' => 'capabilities']);
        abort_unless($invitation->isVisibleTo($request->user(), $capabilities), 404);
        [$access, $input] = $this->chosenAccess($request, $capabilities, $back, ['revision' => ['required', 'string', 'size:64']]);
        $this->invitations->changeAccess($request, $request->user(), $invitation, $access, $input['revision']);

        return redirect()->to($back)->with('invitation_notice', __('The invitation was changed. Its link still works, and nobody was emailed.'));
    }

    /**
     * The access a form chooses, within what the application lets this person give, and the rest of its input.
     *
     * @param  array<string, mixed>  $capabilities
     * @param  array<string, list<string>>  $rules  for the form's other fields
     * @return array{0: array{application_admin: bool, workspaces: list<array{id: string, role: string}>}, 1: array<string, mixed>}
     */
    private function chosenAccess(Request $request, array $capabilities, string $back, array $rules): array
    {
        $contract = new DelegatedContract;
        $accountOnly = $contract->accountOnly($capabilities);
        $offersAdmin = ($capabilities['controls']['application_admin'] ?? false) === true;

        $input = $request->validate([
            ...$rules,
            // Always a choice, never a default: an empty select fails `required`.
            'application_admin' => [$accountOnly || $offersAdmin ? 'required' : 'prohibited', 'boolean'],
            'workspaces' => [$accountOnly ? 'prohibited' : 'sometimes', 'array', 'max:10'],
            'workspaces.*.id' => ['nullable', 'string', 'max:191'],
            'workspaces.*.role' => ['nullable', 'string', 'max:64'],
        ]);

        $workspaces = [];
        foreach ($input['workspaces'] ?? [] as $row) {
            $id = (string) ($row['id'] ?? '');
            $role = (string) ($row['role'] ?? '');
            if ($id === '' && $role === '') {
                continue;
            }
            if ($id === '' || $role === '') {
                throw ValidationException::withMessages(['workspaces' => __('Choose both a workspace and a role for each membership.')])->redirectTo($back);
            }
            if (in_array($id, array_column($workspaces, 'id'), true)) {
                throw ValidationException::withMessages(['workspaces' => __('Choose each workspace once.')])->redirectTo($back);
            }
            $workspaces[] = ['id' => $id, 'role' => $role];
        }
        $access = ['application_admin' => (bool) ($input['application_admin'] ?? false), 'workspaces' => $workspaces];
        if (! $accountOnly && $workspaces === [] && ! $access['application_admin']) {
            throw ValidationException::withMessages(['workspaces' => __('Choose at least one workspace and role, or application administration.')])->redirectTo($back);
        }
        if ($access['application_admin'] && ! $offersAdmin) {
            throw ValidationException::withMessages(['application_admin' => __('The application does not let you give application administration.')])->redirectTo($back);
        }
        if (! $contract->rolesAreAdvertised($capabilities, $access)) {
            throw ValidationException::withMessages(['workspaces' => __('Choose roles the application offers.')])->redirectTo($back);
        }

        return [$access, $input];
    }

    public function resend(Request $request, string $application, AccessInvitation $invitation): RedirectResponse
    {
        // An application's own invitation is managed only through its requesting client.
        abort_unless($invitation->application === $application && ! $invitation->requestedByApplication() && ! $invitation->forRegistration(), 404);
        $this->authorizeInvite($request, $application);
        // A new link must still be one the application would accept now: provisioning and every
        // stored role still advertised, checked before the token is replaced.
        $back = route('auth-manager.applications.access', ['application' => $application]);
        $capabilities = $this->transport->send($request, $application, ['operation' => 'capabilities']);
        abort_unless($invitation->isVisibleTo($request->user(), $capabilities), 404);
        if (($capabilities['controls']['provisioning'] ?? false) !== true) {
            throw ValidationException::withMessages(['invitation' => __('The application no longer accepts new accounts from this provider, so this invitation cannot be sent again. Revoke it instead.')])->redirectTo($back);
        }
        $access = is_array($invitation->access) ? $invitation->access : [];
        if (! (new DelegatedContract)->rolesAreAdvertised($capabilities, $access)
            || (($access['application_admin'] ?? false) === true && ($capabilities['controls']['application_admin'] ?? false) !== true)) {
            throw ValidationException::withMessages(['invitation' => __('The application no longer offers the access this invitation gives, so it cannot be sent again. Revoke it and send a new one.')])->redirectTo($back);
        }
        $registration = RegisteredApplication::query()->where('key', $application)->where('enabled', true)->firstOrFail();

        return $this->issued(route('auth-manager.applications.access', ['application' => $application]),
            $this->invitations->resend($request, $request->user(), $invitation, $registration));
    }

    public function revoke(Request $request, string $application, AccessInvitation $invitation): RedirectResponse
    {
        abort_unless($this->permissions->invitationsEnabled() && $invitation->application === $application && ! $invitation->requestedByApplication() && ! $invitation->forRegistration(), 404);
        if (! $this->permissions->canInvite($request->user(), $application)) {
            throw new DelegatedAccessException('not_authorized', 403);
        }
        // The application's scope for this actor decides whose invitations they may revoke.
        $capabilities = $this->transport->send($request, $application, ['operation' => 'capabilities']);
        abort_unless($invitation->isVisibleTo($request->user(), $capabilities), 404);
        $this->invitations->revoke($request, $request->user(), $invitation);

        return redirect()->route('auth-manager.applications.access', ['application' => $application])
            ->with('invitation_notice', __('Invitation revoked. Its link no longer works.'));
    }

    /**
     * Everything inviting needs that does not depend on whom: the switch, a configured application, the
     * permissions, the transport's own write checks and, for one that sends, a mailer that delivers.
     *
     * @throws DelegatedAccessException
     */
    private function authorizeInvite(Request $request, string $application, bool $sends = true): void
    {
        abort_unless($this->permissions->invitationsEnabled(), 404);
        abort_unless(app(DelegatedAccessApplications::class)->find($application) !== null, 404);
        if (! $this->permissions->canInvite($request->user(), $application)) {
            throw new DelegatedAccessException('not_authorized', 403);
        }
        $this->transport->authorizeWrite($request, $application);
        if ($sends && ! AccessInvitationService::mailDelivers()) {
            throw ValidationException::withMessages(['invitation' => __(self::MAIL_UNCONFIGURED)])
                ->redirectTo(route('auth-manager.applications.access', ['application' => $application]));
        }
    }

    /**
     * The same answer for every address. The link goes only to the invited address, so only its
     * reader can accept; it is shown to the inviter, this once, only when the email failed.
     */
    private function issued(string $back, IssuedInvitation $issued): RedirectResponse
    {
        return redirect()->to($back)->with([
            'invitation_notice' => __(self::SENT_NOTICE),
            'invitation_mail_failed' => ! $issued->sent,
            // Encrypted: the session payload may be stored as plain text, and the link is a bearer token.
            ...($issued->sent ? [] : ['invitation_link' => Crypt::encryptString($issued->link)]),
        ]);
    }
}
