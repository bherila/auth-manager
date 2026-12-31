<?php

namespace BWH\AuthManager\Services\Invitations;

use BWH\AuthManager\Mail\AccessInvitationMail;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessGroupService;
use BWH\AuthManager\Services\AccessLists\InviteAuthority;
use BWH\AuthManager\Services\AccessLists\InviteRefused;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\Mail\OutboundMail;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Support\ApplicationInvitations;
use BWH\AuthManager\Support\ApplicationRegistration;
use BWH\AuthManager\Support\PublicUrl;
use BWH\AuthManager\Support\StaticApplicationClients;
use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\QueryException;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Validation\ValidationException;
use SensitiveParameter;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Throwable;

/**
 * Creating, sending, revoking and accepting invitations to an application.
 *
 * Creating one never looks anybody up: the address is stored and mailed as given, with one template,
 * so the inviter's answer and its timing are the same whether or not the address has an account
 * here. Whether it does is decided only when the link is opened, by its recipient.
 *
 * Tokens are 32 random bytes, shown once (in the email and to the inviter) and stored only as a hash.
 * An invitation is used once, expires, can be revoked, and resending it replaces its token.
 *
 * An application may also request one for itself ({@see RequestingClient}): it carries no roles,
 * admits only to the requesting client, is managed only through that client, and its link is
 * returned to the application every time, so opening it never proves the address: creating an
 * account from it needs a code emailed to the address ({@see InvitationAddressVerification}).
 */
final class AccessInvitationService
{
    /** Base64url of 32 bytes, unpadded. */
    public const TOKEN_PATTERN = '[A-Za-z0-9_-]{43}';

    public function __construct(
        private readonly OAuthClientGrantService $grants,
        private readonly InvitationAudit $audit,
        private readonly InvitationAddressVerification $verification,
        private readonly OutboundMail $mail,
        private readonly InvitationGroups $groups,
        private readonly StaticApplicationClients $clients = new StaticApplicationClients,
        private readonly ApplicationInvitations $applicationInvitations = new ApplicationInvitations,
        private readonly ?InviteAuthority $invites = null,
    ) {}

    private function invites(): InviteAuthority
    {
        return $this->invites ?? app(InviteAuthority::class);
    }

    /**
     * @param  array{application_admin: bool, workspaces: list<array{id: string, role: string}>}  $access
     * @param  list<int>  $groupIds  access groups to join on acceptance, which only a provider administrator may choose
     */
    public function create(Request $request, User $inviter, RegisteredApplication $application, string $email, array $access, ?RequestingClient $via = null, array $groupIds = []): IssuedInvitation
    {
        $email = trim($email);
        if ($via !== null) {
            // Admission only: whatever the caller passed, an application's own invitation carries no
            // roles, and an application never chooses groups.
            $access = ['application_admin' => false, 'workspaces' => []];
            $groupIds = [];
        }
        $this->throttle($inviter, $email, $via);
        $token = $this->newToken();

        $normalized = AccessInvitation::normalizeEmail($email);
        $invitation = $this->serialized(fn (): AccessInvitation => DB::transaction(function () use ($request, $inviter, $application, $email, $normalized, $access, $token, $via, $groupIds): AccessInvitation {
            $groups = [];
            if ($groupIds !== []) {
                // Invitations are locked before the directory, wherever both are.
                $this->pendingKeyHolders($application->key, $normalized, null, $via)->get();
                $groups = $this->groups->choice($request, $inviter, $groupIds);
            }
            // Older invitations give up the pending key before this one takes it.
            $superseded = $this->supersede($inviter, $application->key, $normalized, null, $via);
            // A reviewed send never authorizes replacing a pending invitation.
            abort_if($request->attributes->has('reviewed_invitation') && $superseded !== [], 409);
            $paid = $this->spendInvite($inviter, $application, $superseded, $via);
            $invitation = AccessInvitation::query()->create([
                'application' => $application->key,
                'requesting_client_id' => $via?->clientId,
                'email' => $email,
                'email_normalized' => $normalized,
                'token_hash' => AccessInvitation::hashToken($token),
                'pending_key' => AccessInvitation::pendingKey($application->key, $normalized, $via?->clientId),
                'link_handed_over' => true,
                'inviter_id' => $inviter->getKey(),
                'inviter_credential_version' => (int) $inviter->credential_version,
                'access' => $access,
                'expires_at' => now()->addDays($this->expiresAfterDays($application)),
                ...$paid,
                ...$groups,
            ]);
            // Only the shape: workspace ids and role names are the application's, and the invitation
            // row that holds them goes when it is purged; the audit row stays.
            $this->audit->record(InvitationAudit::CREATED, $invitation, $request, $inviter, metadata: [
                'application_admin' => $access['application_admin'], 'workspace_count' => count($access['workspaces']),
                ...($invitation->groupIds() === [] ? [] : ['access_group_ids' => $invitation->groupIds()]),
                ...$this->viaMetadata($via, $inviter),
            ]);
            $this->auditSuperseded($request, $inviter, $superseded, $invitation, $via);

            return $invitation;
        }, 3), $via);

        return new IssuedInvitation($invitation, $this->link($token), $this->deliver($request, $inviter, $invitation, $application, $token, $via));
    }

    /**
     * The invitation an invite code mints for the address its redeemer gave (docs/application-access-lists.md,
     * "Invite codes"). The link goes to that address only, so opening it proves the address. The
     * code is checked again, and a use spent, when the invitation is accepted. Asking again from the
     * same code for the same address replaces the pending invitation.
     */
    public function createFromCode(Request $request, ApplicationInviteCode $code, RegisteredApplication $application, string $email): IssuedInvitation
    {
        $email = trim($email);
        $normalized = AccessInvitation::normalizeEmail($email);
        $recipientKey = 'access-invite-recipient:'.hash('sha256', $normalized);
        if (RateLimiter::tooManyAttempts($recipientKey, max(1, (int) config('delegated-access.invitations.per_recipient_per_day', 5)))) {
            throw ValidationException::withMessages(['email' => __('Too many invitations went to this address today. Try again tomorrow.')]);
        }
        RateLimiter::hit($recipientKey, 86400);
        $token = $this->newToken();
        $owner = $code->owner === null ? null : User::query()->find($code->owner);

        $invitation = $this->serialized(fn (): AccessInvitation => DB::transaction(function () use ($request, $code, $application, $email, $normalized, $token, $owner): AccessInvitation {
            $pendingKey = AccessInvitation::codePendingKey($application->key, $normalized, (int) $code->getKey());
            $previous = AccessInvitation::query()->where('pending_key', $pendingKey)->lockForUpdate()->get();
            foreach ($previous as $replaced) {
                $replaced->forceFill(['pending_key' => null, ...($replaced->isPending() ? ['revoked_at' => now()] : [])])->save();
            }
            $invitation = AccessInvitation::query()->create([
                'application' => $application->key,
                'invite_code_id' => $code->getKey(),
                'email' => $email,
                'email_normalized' => $normalized,
                'token_hash' => AccessInvitation::hashToken($token),
                'pending_key' => $pendingKey,
                'link_handed_over' => false,
                'inviter_id' => $owner?->getKey(),
                'inviter_credential_version' => (int) ($owner?->credential_version ?? 0),
                'access' => ['application_admin' => false, 'workspaces' => []],
                'expires_at' => $this->expiryFor($application, $code),
            ]);
            $this->audit->record(InvitationAudit::CREATED, $invitation, $request, null, metadata: [
                'via' => 'code', 'invite_code_id' => $code->getKey(), 'replaced' => $previous->count(),
            ]);

            return $invitation;
        }));

        return new IssuedInvitation($invitation, $this->link($token), $this->deliver($request, null, $invitation, $application, $token));
    }

    /**
     * The sign-up link someone asked for at the provider's sign-up page (docs/application-registration.md,
     * "Sign-up page"). Like an invite code's invitation it carries no inviter and no roles, and its
     * link goes to the address only, so opening it proves the address. Accepting it creates the
     * account, or admits an existing one, with a `registration` admission. Asking again for the same
     * address replaces the pending link.
     *
     * Creating one never looks anybody up, so the page answers the same whether or not the address
     * has an account; the link decides, when its recipient opens it.
     *
     * @throws ValidationException
     */
    public function createForRegistration(Request $request, RegisteredApplication $application, string $email): IssuedInvitation
    {
        $email = trim($email);
        $normalized = AccessInvitation::normalizeEmail($email);
        $recipientKey = 'access-invite-recipient:'.hash('sha256', $normalized);
        if (RateLimiter::tooManyAttempts($recipientKey, max(1, (int) config('delegated-access.invitations.per_recipient_per_day', 5)))) {
            throw ValidationException::withMessages(['email' => __('Too many emails went to this address today. Try again tomorrow.')]);
        }
        RateLimiter::hit($recipientKey, 86400);
        $token = $this->newToken();

        $invitation = $this->serialized(fn (): AccessInvitation => DB::transaction(function () use ($request, $application, $email, $normalized, $token): AccessInvitation {
            $pendingKey = AccessInvitation::registrationPendingKey($application->key, $normalized);
            $previous = AccessInvitation::query()->where('pending_key', $pendingKey)->lockForUpdate()->get();
            foreach ($previous as $replaced) {
                $replaced->forceFill(['pending_key' => null, ...($replaced->isPending() ? ['revoked_at' => now()] : [])])->save();
            }
            $invitation = AccessInvitation::query()->create([
                'application' => $application->key,
                'registration' => true,
                'email' => $email,
                'email_normalized' => $normalized,
                'token_hash' => AccessInvitation::hashToken($token),
                'pending_key' => $pendingKey,
                'link_handed_over' => false,
                'inviter_id' => null,
                'inviter_credential_version' => 0,
                'access' => ['application_admin' => false, 'workspaces' => []],
                'expires_at' => now()->addDays($this->expiresAfterDays()),
            ]);
            $this->audit->record(InvitationAudit::CREATED, $invitation, $request, null, metadata: [
                'via' => 'registration', 'replaced' => $previous->count(),
            ]);

            return $invitation;
        }));

        return new IssuedInvitation($invitation, $this->link($token), $this->deliver($request, null, $invitation, $application, $token));
    }

    private function checkReview(Request $request, User $actor, AccessInvitation $locked): void
    {
        $review = $request->attributes->get('reviewed_invitation');
        if ($review !== null) {
            abort_unless($locked->isPending() && (int) $locked->inviter_id === $actor->id
                && $review['application'] === $locked->application && $review['email'] === $locked->email
                && $review['access'] === $locked->access && $review['send_count'] === $locked->send_count
                && $review['expires'] === $locked->expires_at->timestamp, 409);
        }
    }

    /** A new token and expiry for a pending or expired invitation; the old link stops working. */
    public function resend(Request $request, User $actor, AccessInvitation $invitation, RegisteredApplication $application, ?RequestingClient $via = null): IssuedInvitation
    {
        $this->throttle($actor, $invitation->email, $via);
        $token = $this->newToken();

        $invitation = $this->serialized(fn (): AccessInvitation => DB::transaction(function () use ($request, $actor, $invitation, $application, $token, $via): AccessInvitation {
            $locked = AccessInvitation::query()->lockForUpdate()->findOrFail($invitation->getKey());
            $this->assertSamePath($locked, $via);
            $this->checkReview($request, $actor, $locked);
            if (! in_array($locked->status(), [AccessInvitation::STATUS_PENDING, AccessInvitation::STATUS_EXPIRED], true)) {
                throw $via === null
                    ? ValidationException::withMessages(['invitation' => __('Only a pending or expired invitation can be sent again.')])
                    : new ApplicationInvitationRefused('invitation_not_pending', 409, 'Only a pending or expired invitation can be sent again.');
            }
            $code = $locked->invite_code_id === null ? null : ApplicationInviteCode::query()->find($locked->invite_code_id);
            if ($code?->personal && $code->unavailable() !== null) {
                throw ValidationException::withMessages(['invitation' => __('The link this invitation came from is over. Send a new invitation.')]);
            }
            $previousInviter = $locked->inviter_id;
            $superseded = $this->supersede($actor, $locked->application, $locked->email_normalized, $locked->getKey(), $via);
            foreach ($superseded as $previous) {
                $this->settleInvite($previous);
            }
            // One given back when it expired, or due to be, is spent again to send it again.
            if ($locked->status() === AccessInvitation::STATUS_EXPIRED && $application->return_expired_invites) {
                $this->settleInvite($locked);
            }
            $paid = $locked->allowance_subject === null || $locked->allowance_settled_at === null ? []
                : $this->spend($actor, $application, $via);
            // Whoever resends passed the full write gate just now, so the roles are theirs to give. The
            // groups stay whoever chose them's: resending takes no authority over groups.
            $locked->forceFill([
                'token_hash' => AccessInvitation::hashToken($token),
                'expires_at' => $this->expiryFor($application, $code),
                ...$paid,
                'inviter_id' => $actor->getKey(),
                'inviter_credential_version' => (int) $actor->credential_version,
                'pending_key' => AccessInvitation::pendingKey($locked->application, $locked->email_normalized, $locked->requesting_client_id),
                // A new token: unproven until its email is sent.
                'link_handed_over' => true,
                // Codes were bound to the old link; this one starts with none.
                'verification_attempts' => 0, 'verification_send_count' => 0,
            ])->save();
            $locked->acceptanceCodes()->delete();
            $this->audit->record(InvitationAudit::RESENT, $locked, $request, $actor, metadata: [
                'previous_inviter_id' => $previousInviter, ...$this->viaMetadata($via, $actor),
            ]);
            $this->auditSuperseded($request, $actor, $superseded, $locked, $via);

            return $locked;
        }), $via);

        return new IssuedInvitation($invitation, $this->link($token), $this->deliver($request, $actor, $invitation, $application, $token, $via));
    }

    /**
     * Change what a pending invitation from the provider's pages gives, keeping its link, expiry and
     * groups, and emailing nobody. Whoever changes it becomes the inviter, as with {@see resend()}:
     * the roles are applied as theirs. An acceptance takes the same lock first, so it applies either
     * the old access or the new, never a mix.
     *
     * @param  array{application_admin: bool, workspaces: list<array{id: string, role: string}>}  $access
     */
    public function changeAccess(Request $request, User $actor, AccessInvitation $invitation, array $access, string $revision): AccessInvitation
    {
        return DB::transaction(function () use ($request, $actor, $invitation, $access, $revision): AccessInvitation {
            $locked = AccessInvitation::query()->lockForUpdate()->findOrFail($invitation->getKey());
            $this->assertSamePath($locked, null);
            $locked->assertEditable('access', $revision);
            $previousInviter = $locked->inviter_id;
            $locked->forceFill([
                'access' => $access, 'inviter_id' => $actor->getKey(), 'inviter_credential_version' => (int) $actor->credential_version,
            ])->save();
            $this->audit->record(InvitationAudit::ACCESS_CHANGED, $locked, $request, $actor, metadata: [
                'application_admin' => $access['application_admin'], 'workspace_count' => count($access['workspaces']),
                'previous_inviter_id' => $previousInviter,
            ]);

            return $locked;
        });
    }

    /**
     * @return AccessInvitation the invitation as it now stands: revoked, or as it was if already revoked
     */
    public function revoke(Request $request, User $actor, AccessInvitation $invitation, ?RequestingClient $via = null): AccessInvitation
    {
        return DB::transaction(function () use ($request, $actor, $invitation, $via): AccessInvitation {
            $locked = AccessInvitation::query()->lockForUpdate()->findOrFail($invitation->getKey());
            $this->assertSamePath($locked, $via);
            $this->checkReview($request, $actor, $locked);
            if ($locked->accepted_at !== null) {
                throw $via === null
                    ? ValidationException::withMessages(['invitation' => __('This invitation was already accepted. Change the person\'s access instead.')])
                    : new ApplicationInvitationRefused('invitation_accepted', 409, 'This invitation was already accepted.');
            }
            if ($locked->revoked_at !== null) {
                return $locked;
            }
            $locked->forceFill(['revoked_at' => now(), 'revoked_by' => $actor->getKey(), 'pending_key' => null])->save();
            $this->settleInvite($locked);
            $this->audit->record(InvitationAudit::REVOKED, $locked, $request, $actor, metadata: $this->viaMetadata($via, $actor));

            return $locked;
        });
    }

    /**
     * The application's `invite` entries and the inviter's allowance, when they are in force
     * (docs/application-access-lists.md, "Inviting"). Replacing one's own pending invitation to
     * the same address spends nothing; superseding someone else's gives theirs back.
     *
     * @param  list<AccessInvitation>  $superseded
     * @return array{allowance_subject: ?int, allowance_expires_at: ?CarbonInterface, allowance_settled_at: ?CarbonInterface} what the new invitation records
     *
     * @throws ApplicationInvitationRefused|ValidationException
     */
    private function spendInvite(User $inviter, RegisteredApplication $application, array $superseded, ?RequestingClient $via): array
    {
        $own = null;
        foreach ($superseded as $previous) {
            if ((int) $previous->inviter_id === (int) $inviter->getKey()) {
                $own = $previous;
            } else {
                $this->settleInvite($previous);
            }
        }
        $paid = $this->spend($inviter, $application, $via, replacement: $own !== null);
        if ($own === null) {
            return $paid;
        }
        // The replacement takes over what the replaced one paid, so it is given back once.
        $paid = $own->only(['allowance_subject', 'allowance_expires_at', 'allowance_settled_at']);
        $own->forceFill(['allowance_subject' => null, 'allowance_expires_at' => null, 'allowance_settled_at' => now()])->save();

        return $paid;
    }

    /**
     * @return array{allowance_subject: ?int, allowance_expires_at: ?CarbonInterface, allowance_settled_at: ?CarbonInterface}
     *
     * @throws ApplicationInvitationRefused|ValidationException
     */
    private function spend(User $inviter, RegisteredApplication $application, ?RequestingClient $via, bool $replacement = false): array
    {
        try {
            return $this->invites()->spend($inviter, $application, administrator: $via === null && $inviter->hasRole('admin'), replacement: $replacement);
        } catch (InviteRefused $refused) {
            throw $via === null
                ? ValidationException::withMessages(['email' => $refused->getMessage()])
                : new ApplicationInvitationRefused($refused->error, 403, $refused->getMessage());
        }
    }

    /** An invitation that goes unaccepted gives back what it spent, to whoever paid. */
    private function settleInvite(AccessInvitation $invitation): bool
    {
        $application = RegisteredApplication::query()->where('key', $invitation->application)->first();

        return $application instanceof RegisteredApplication && $this->invites()->settle($invitation, $application);
    }

    /**
     * Give back the invitations that expired unaccepted, for applications set to return them.
     *
     * @return int how many were given back
     */
    public function returnExpired(): int
    {
        $returned = 0;
        foreach (RegisteredApplication::query()->where('return_expired_invites', true)->pluck('key') as $key) {
            AccessInvitation::query()->where('application', $key)
                ->whereNull('accepted_at')->whereNull('revoked_at')->where('expires_at', '<', now())
                ->whereNotNull('allowance_subject')->whereNull('allowance_settled_at')
                ->select('id')->lazyById(500)
                ->each(function (AccessInvitation $expired) use (&$returned): void {
                    $returned += (int) DB::transaction(function () use ($expired): bool {
                        // It may have been sent again since it was found.
                        $locked = AccessInvitation::query()->lockForUpdate()->find($expired->getKey());

                        return $locked?->status() === AccessInvitation::STATUS_EXPIRED && $this->settleInvite($locked);
                    });
                });
        }

        return $returned;
    }

    /**
     * Each path manages only its own invitations: the provider's pages never touch one an application
     * requested, and an application only those requested through its own client.
     *
     * @throws ApplicationInvitationRefused|NotFoundHttpException
     */
    private function assertSamePath(AccessInvitation $invitation, ?RequestingClient $via): void
    {
        if ($invitation->requesting_client_id === $via?->clientId) {
            return;
        }
        if ($via !== null) {
            throw new ApplicationInvitationRefused('invitation_not_found', 404, 'No such invitation for this client.');
        }
        abort(404);
    }

    /**
     * Audit metadata for an application's own invitation: the requesting client and the actor's
     * provider subject, as its assertion named it.
     *
     * @return array<string, mixed>
     */
    private function viaMetadata(?RequestingClient $via, ?User $actor): array
    {
        return $via === null || $actor === null ? [] : [
            'via' => 'application', 'oauth_client_id' => $via->clientId,
            'actor_subject' => $actor->providerSubject(), 'link_returned' => true,
        ];
    }

    /**
     * Free the pending key for this application and address: every other invitation holding it gives
     * it up, and one still pending is revoked, so only the newest link works. Matches on invitations
     * alone, never on accounts, so it reveals nothing more than creating one does. Runs inside the
     * creating or resending transaction, before the key is taken.
     *
     * @return list<AccessInvitation> the invitations it revoked
     */
    private function supersede(User $actor, string $application, string $normalized, ?int $except, ?RequestingClient $via = null): array
    {
        $revoked = [];
        foreach ($this->pendingKeyHolders($application, $normalized, $except, $via)->get() as $invitation) {
            $pending = $invitation->isPending();
            $invitation->forceFill(['pending_key' => null, ...($pending ? ['revoked_at' => now(), 'revoked_by' => $actor->getKey()] : [])])->save();
            if ($pending) {
                $revoked[] = $invitation;
            }
        }

        return $revoked;
    }

    /**
     * Only invitations from the same path: an application's own never revokes one sent from the
     * provider's pages (which may carry roles), nor one requested through another client. Nor does
     * an invitation revoke a sign-up link its recipient asked for.
     *
     * @return Builder<AccessInvitation>
     */
    private function pendingKeyHolders(string $application, string $normalized, ?int $except, ?RequestingClient $via): Builder
    {
        return AccessInvitation::query()
            ->where('application', $application)
            ->where('email_normalized', $normalized)
            ->where('registration', false)
            ->when($via === null, fn ($query) => $query->whereNull('requesting_client_id'),
                fn ($query) => $query->where('requesting_client_id', $via->clientId))
            ->whereNotNull('pending_key')
            ->when($except !== null, fn ($query) => $query->whereKeyNot($except))
            ->lockForUpdate();
    }

    /**
     * @param  list<AccessInvitation>  $superseded
     */
    private function auditSuperseded(Request $request, User $actor, array $superseded, AccessInvitation $by, ?RequestingClient $via = null): void
    {
        foreach ($superseded as $invitation) {
            $this->audit->record(InvitationAudit::REVOKED, $invitation, $request, $actor, metadata: [
                'reason' => 'superseded', 'superseded_by' => $by->getKey(), ...$this->viaMetadata($via, $actor),
            ]);
        }
    }

    /**
     * Run a create or resend; if a concurrent one took the pending key first, run it once more, when
     * it supersedes that one. A second loss fails closed, with no invitation changed.
     *
     * @template T
     *
     * @param  \Closure(): T  $work
     * @return T
     */
    private function serialized(\Closure $work, ?RequestingClient $via = null): mixed
    {
        try {
            return $work();
        } catch (UniqueConstraintViolationException) {
            try {
                return $work();
            } catch (UniqueConstraintViolationException) {
                throw $via === null
                    ? ValidationException::withMessages(['email' => __('Another invitation to this address was being sent at the same moment. Try again.')])
                    : new ApplicationInvitationRefused('concurrent_invitation', 409, 'Another invitation to this address was being sent at the same moment. Try again.');
            }
        }
    }

    /** The pending invitation this token opens, or null for any other token: one answer for all. */
    public function findPending(#[SensitiveParameter] string $token): ?AccessInvitation
    {
        if (preg_match('/^'.self::TOKEN_PATTERN.'$/D', $token) !== 1) {
            return null;
        }
        $invitation = AccessInvitation::query()->where('token_hash', AccessInvitation::hashToken($token))->first();

        return $invitation instanceof AccessInvitation && $invitation->isPending() ? $invitation : null;
    }

    /**
     * The provider account with the invited address, case-insensitively, deleted or not.
     *
     * Fails closed when more than one account matches (a database whose unique index is case
     * sensitive can hold case variants): choosing one would bind the invitation to whichever row
     * came back first. With none, no case variant exists, so creating an account is safe.
     *
     * @throws InvitationUnavailable `ambiguous_account`
     */
    public function accountFor(AccessInvitation $invitation, bool $lock = false): ?User
    {
        $query = User::withTrashed();
        if ($lock) {
            $query->lockForUpdate();
        }
        $matches = User::holdingEmail(clone $query, $invitation->email_normalized);
        if ($matches->count() > 1) {
            throw new InvitationUnavailable('ambiguous_account');
        }

        // None holds it: another spelling of someone's mailbox. Merged: the account that was kept.
        $account = $matches->first();
        if ($account === null && count(User::mailboxHolders(clone $query, $invitation->email_normalized)) > 1) {
            throw new InvitationUnavailable('ambiguous_account');
        }

        return $account === null || $account->isMerged() ? User::reachedBy($query, $invitation->email_normalized) : $account;
    }

    /**
     * Accept, in this order under the invitation's lock: mark it used, then admit the person to the
     * application's sign-in clients, then put them in the invitation's groups ({@see InvitationGroups}).
     * Roles are applied after this commits, by {@see InvitationRoles}.
     *
     * Either `$signedIn` is the active account with the invited address, or `$newAccount` creates
     * one with that address when none exists. Anything else, or an invitation that stopped being
     * pending, throws without changing anything.
     *
     * An application's own invitation creates an account only with the code emailed to the invited
     * address ({@see InvitationAddressVerification}), checked and spent under the same lock; a wrong
     * one throws {@see InvitationCodeRejected} after its attempt is committed, creating nothing.
     *
     * @param  string  $tokenHash  the hash of the token the request presented
     * @param  array{name: string, password: string, code?: string|null}|null  $newAccount
     * @return array{0: User, 1: bool} the person, and whether their account was created now
     *
     * @throws InvitationUnavailable|InvitationCodeRejected
     */
    public function accept(Request $request, AccessInvitation $invitation, string $tokenHash, ?User $signedIn, #[SensitiveParameter] ?array $newAccount): array
    {
        $rejected = null;
        $accepted = DB::transaction(function () use ($request, $invitation, $tokenHash, $signedIn, $newAccount, &$rejected): ?array {
            $locked = AccessInvitation::query()->lockForUpdate()->find($invitation->getKey());
            // The presented token must still be the current one: a resend that committed after the link
            // was opened replaced it, and the old link must not accept.
            if (! $locked instanceof AccessInvitation || ! $locked->isPending() || ! hash_equals($locked->token_hash, $tokenHash)) {
                throw new InvitationUnavailable('not_pending');
            }
            $directory = $this->groups->lockFor($locked);
            // An application's own invitation admits through its requesting client, and only while that
            // client may still request invitations; the grant is a person entry on the application's
            // list, so it covers every client of the application.
            $clientIds = match (true) {
                $locked->requesting_client_id !== null => array_values(array_filter([$this->applicationInvitations->admittingClient($locked)])),
                // A sign-up link admits only while the application still takes sign-ups.
                $locked->forRegistration() => $this->signUpOpen($locked->application) ? $this->clientIds($locked->application) : [],
                default => $this->clientIds($locked->application),
            };
            if ($clientIds === []) {
                throw new InvitationUnavailable('application_unavailable');
            }

            $account = $this->accountFor($locked, true);
            $verified = false;
            if ($newAccount !== null) {
                if (app(FederationPolicy::class)->requiresUpstream($locked->email)) {
                    throw new InvitationUnavailable('sign_in_required');
                }
                if ($account !== null || $signedIn !== null) {
                    throw new InvitationUnavailable('account_exists');
                }
                // The link went to the application too: only the code sent to the address proves it.
                if ($locked->requestedByApplication()) {
                    $outcome = $this->verification->consume($request, $locked, $newAccount['code'] ?? null);
                    if ($outcome !== InvitationAddressVerification::VERIFIED) {
                        // Return rather than throw, so the spent attempt commits.
                        $rejected = $outcome;

                        return null;
                    }
                    $verified = true;
                }
                try {
                    $person = User::query()->create([
                        'name' => $newAccount['name'], 'email' => $locked->email,
                        'password' => $newAccount['password'], 'user_role' => 'user',
                    ]);
                } catch (QueryException) {
                    // The address was taken by an account created at the same moment.
                    throw new InvitationUnavailable('account_exists');
                }
                // Opening the emailed link is proof of the address; a link handed to the inviter is not,
                // but the code emailed to the address is.
                if (! $locked->link_handed_over || $verified) {
                    $person->forceFill(['email_verified_at' => now()])->save();
                }
                $created = true;
            } else {
                if (! $account instanceof User || ! $signedIn instanceof User
                    || $account->getKey() !== $signedIn->getKey() || ! $account->canLogin()) {
                    throw new InvitationUnavailable('wrong_account');
                }
                $person = $account;
                $created = false;
            }

            $code = $locked->invite_code_id === null ? null : $this->spendCode($locked, $person);
            $locked->forceFill(['accepted_at' => now(), 'accepted_user_id' => $person->getKey(), 'pending_key' => null])->save();
            $granted = [];
            [$source, $sourceId] = match (true) {
                $code !== null => [ApplicationAccessEntry::SOURCE_CODE, (string) $code->getKey()],
                $locked->forRegistration() => [ApplicationAccessEntry::SOURCE_REGISTRATION, (string) $locked->getKey()],
                default => [ApplicationAccessEntry::SOURCE_INVITATION, (string) $locked->getKey()],
            };
            foreach ($clientIds as $clientId) {
                if ($this->grants->grant((string) $person->getKey(), $clientId, $source, $locked->inviter_id === null ? null : (int) $locked->inviter_id, $sourceId)) {
                    $granted[] = $clientId;
                }
            }
            if ($created) {
                app(AccessGroupService::class)->joinDefaultGroups($person, $locked->forRegistration() ? AccessGroupService::JOINED_BY_APPLICATION_REGISTRATION : AccessGroupService::JOINED_BY_INVITATION);
            }
            if ($directory !== null) {
                $this->groups->join($locked, $person, $directory);
            }
            $this->audit->record(InvitationAudit::ACCEPTED, $locked, $request, $person, $person, metadata: [
                'account_created' => $created, 'oauth_client_ids' => $granted, 'link_handed_over' => $locked->link_handed_over,
                ...($locked->requesting_client_id === null ? [] : [
                    'via' => 'application', 'oauth_client_id' => $locked->requesting_client_id,
                    'actor_subject' => $locked->inviter_id === null ? null : (User::withTrashed()->find($locked->inviter_id)?->providerSubject() ?? (string) $locked->inviter_id), 'link_returned' => true,
                    'address_verified' => $created ? $verified : null,
                ]),
            ]);

            return [$person, $created];
        }, 3);
        if ($accepted === null) {
            throw new InvitationCodeRejected((string) $rejected);
        }

        return $accepted;
    }

    /**
     * Spend one use of the code an invitation came from, under its lock: a code used up, expired or
     * revoked since the invitation was sent admits nobody more.
     *
     * @throws InvitationUnavailable
     */
    private function spendCode(AccessInvitation $invitation, User $person): ApplicationInviteCode
    {
        $code = ApplicationInviteCode::query()->lockForUpdate()->find($invitation->invite_code_id);
        if (! $code instanceof ApplicationInviteCode) {
            throw new InvitationUnavailable('code_unavailable');
        }
        // Someone who already redeemed this code spends nothing more; anyone else needs a use left.
        if ($code->redeemedBy($person)) {
            return $code;
        }
        if ($code->unavailable() !== null) {
            throw new InvitationUnavailable('code_unavailable');
        }
        // Whoever made a personal link must still be allowed to invite when it is used.
        $application = RegisteredApplication::query()->find($code->registered_application_id);
        if ($code->personal && ! ($application instanceof RegisteredApplication && $this->invites()->ownerPermits($code, $application))) {
            throw new InvitationUnavailable('code_unavailable');
        }
        // As when they open it signed in: one's own link, say to check it, is not used up.
        if (! $code->personal || $code->owner !== (int) $person->getKey()) {
            $code->recordRedemption($person);
        }

        return $code;
    }

    /** When an invitation expires: with the personal link it came from, if that is sooner. */
    private function expiryFor(RegisteredApplication $application, ?ApplicationInviteCode $code): CarbonInterface
    {
        $expires = now()->addDays($this->expiresAfterDays($application));

        return $code?->personal && $code->expires_at?->isBefore($expires) ? $code->expires_at : $expires;
    }

    /**
     * Whether the default mailer delivers mail. `log` writes the whole message, link included, to the
     * application log, and `array` keeps it in memory; either would report an invitation sent that
     * nobody received. A failover or round-robin mailer counts only if none of its mailers is one.
     */
    public static function mailDelivers(): bool
    {
        $mailers = (array) config('mail.mailers', []);
        $pending = [(string) config('mail.default')];
        $seen = [];
        while ($pending !== []) {
            $name = array_pop($pending);
            if (isset($seen[$name])) {
                continue;
            }
            $seen[$name] = true;
            $transport = $mailers[$name]['transport'] ?? null;
            if (! is_string($transport) || in_array($transport, ['log', 'array'], true)) {
                return false;
            }
            if (in_array($transport, ['failover', 'roundrobin'], true)) {
                array_push($pending, ...array_map('strval', (array) ($mailers[$name]['mailers'] ?? [])));
            }
        }

        return true;
    }

    /** On the configured application URL: the link is mailed, or handed to an application to send. */
    public function link(#[SensitiveParameter] string $token): string
    {
        return PublicUrl::route('auth-manager.invitations.show', ['token' => $token]);
    }

    /** How long an invitation lasts: the application's own setting, or the operator's for every other one. */
    public function expiresAfterDays(?RegisteredApplication $application = null): int
    {
        return max(1, $application->invitation_days ?? (int) config('delegated-access.invitations.expires_after_days', 7));
    }

    /** Whether the application still takes sign-ups ({@see ApplicationRegistration::takesSignUps()}). */
    private function signUpOpen(string $application): bool
    {
        $registration = RegisteredApplication::query()->where('key', $application)->first();

        return $registration instanceof RegisteredApplication && app(ApplicationRegistration::class)->takesSignUps($registration);
    }

    /**
     * @return list<string> the eligible static clients of the enabled registration
     */
    private function clientIds(string $application): array
    {
        $registration = RegisteredApplication::query()->where('key', $application)->where('enabled', true)->first();
        if (! $registration instanceof RegisteredApplication) {
            return [];
        }

        return $registration->clients()->get()
            ->filter(fn (PassportClient $client): bool => $this->clients->eligible($client))
            ->map(fn (PassportClient $client): string => (string) $client->getKey())
            ->values()->all();
    }

    private function deliver(Request $request, ?User $actor, AccessInvitation $invitation, RegisteredApplication $application, #[SensitiveParameter] string $token, ?RequestingClient $via = null): bool
    {
        try {
            $this->mail->send(OutboundMailMessage::KIND_ACCESS_INVITATION, $invitation->email,
                new AccessInvitationMail(
                    $application->name,
                    $this->link($token),
                    max(1, (int) round(now()->diffInDays($invitation->expires_at))),
                    $invitation->forRegistration(),
                    $application->launch_url,
                ), $invitation);
            $sent = true;
        } catch (Throwable $failure) {
            // Never the message or the transport's text: either could carry the link or a credential.
            Log::warning('An invitation email could not be sent.', ['invitation_id' => $invitation->getKey(), 'exception' => $failure::class]);
            $sent = false;
        }
        if ($sent) {
            // An application's own invitation returns its link to the application every time, so
            // opening it never proves the address, sent or not.
            $invitation->forceFill(['last_sent_at' => now(), 'send_count' => $invitation->send_count + 1,
                'link_handed_over' => $via !== null])->save();
        }
        $this->audit->record(InvitationAudit::SENT, $invitation, $request, $actor, succeeded: $sent, metadata: $this->viaMetadata($via, $actor));
        if (! $sent && $via === null) {
            // The link is handed to the inviter only now, to share another way, so whoever opens it
            // is no longer proven to read the invited address.
            $this->audit->record(InvitationAudit::LINK_SHOWN, $invitation, $request, $actor);
        }

        return $sent;
    }

    /**
     * Per inviter and per recipient address, counted whether or not that address has an account.
     *
     * @throws ValidationException
     */
    private function throttle(User $actor, string $email, ?RequestingClient $via = null): void
    {
        $recipientKey = 'access-invite-recipient:'.hash('sha256', AccessInvitation::normalizeEmail($email));
        $perRecipient = max(1, (int) config('delegated-access.invitations.per_recipient_per_day', 5));
        if ($via !== null) {
            $this->throttleApplication($actor, $via, $recipientKey, $perRecipient);

            return;
        }
        $inviterKey = 'access-invite-inviter:'.$actor->getKey();
        $perInviter = max(1, (int) config('delegated-access.invitations.per_inviter_per_hour', 20));
        if (RateLimiter::tooManyAttempts($inviterKey, $perInviter)) {
            throw ValidationException::withMessages(['email' => __('You have sent too many invitations. Try again later.')]);
        }
        if (RateLimiter::tooManyAttempts($recipientKey, $perRecipient)) {
            throw ValidationException::withMessages(['email' => __('Too many invitations went to this address today. Try again tomorrow.')]);
        }
        RateLimiter::hit($inviterKey, 3600);
        RateLimiter::hit($recipientKey, 86400);
    }

    /**
     * A personal link counts against the same budgets as the invitations it stands in for.
     *
     * @throws ApplicationInvitationRefused
     */
    public function throttleLink(User $actor, RequestingClient $via): void
    {
        $this->throttleApplication($actor, $via, null, 0);
    }

    /**
     * Per requesting client, per actor and per recipient address (that budget shared with the
     * provider's own invitations), counted whether or not the address has an account.
     *
     * @throws ApplicationInvitationRefused
     */
    private function throttleApplication(User $actor, RequestingClient $via, ?string $recipientKey, int $perRecipient): void
    {
        $limits = array_filter([
            'application' => ['application-invite-client:'.$via->clientId, max(1, (int) config('application-invitations.per_application_per_hour', 100)), 3600],
            'actor' => ['application-invite-actor:'.$actor->getKey(), max(1, (int) config('application-invitations.per_actor_per_hour', 20)), 3600],
            'recipient' => $recipientKey === null ? null : [$recipientKey, $perRecipient, 86400],
        ]);
        foreach ($limits as $limit => [$key, $max]) {
            if (RateLimiter::tooManyAttempts($key, $max)) {
                throw new ApplicationInvitationRefused('rate_limited', 429, 'Too many invitations. Try again later.', ['limit' => $limit],
                    ['Retry-After' => (string) max(1, RateLimiter::availableIn($key))]);
            }
        }
        foreach ($limits as [$key, , $decay]) {
            RateLimiter::hit($key, $decay);
        }
    }

    private function newToken(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }
}
