<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\Auth\OAuth\DelegatedAccess\DelegatedAccessException;
use BWH\Auth\OAuth\DelegatedAccess\DelegatedContract;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ManagedSignIns;
use BWH\AuthManager\Services\DelegatedAccess\DelegatedAccessTransport;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use BWH\AuthManager\Services\Invitations\InvitationGroups;
use BWH\AuthManager\Support\ApplicationGrantHolders;
use BWH\AuthManager\Support\DelegatedAccessApplications;
use BWH\AuthManager\Support\DelegatedAccessPermissions;
use BWH\AuthManager\Support\FreshSignIn;
use BWH\AuthManager\Support\RelyingApplications;
use Closure;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\View\View;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Validation\ValidationException;

class ApplicationAccessController extends Controller
{
    /** One reply for every exact-email provisioning outcome, so it reveals nobody. @i18n */
    public const EMAIL_PROVISION_NOTICE = 'If that person can sign in to this application and has no account there yet, their account now exists with the access you chose. Find them in the account list to confirm.';

    /** @i18n */
    public const REMOVED_NOTICE = 'The application removed the access you manage for this account. The account and its history remain in the application.';

    public function __construct(
        private readonly DelegatedAccessTransport $transport,
        private readonly ApplicationGrantHolders $grantHolders,
        private readonly DelegatedAccessPermissions $permissions,
    ) {}

    public function directory(Request $request, RelyingApplications $applications, DelegatedAccessApplications $delegated): View
    {
        $integrations = config('delegated-access.enabled') && config('application-registry.launch_enabled');
        $signInApplications = app(ManagedSignIns::class)->applications($request->user());
        abort_unless($integrations || $signInApplications->isNotEmpty(), 404);

        // A malformed application map lists nothing: the page's existing no-integrations state.
        return view('applications.manage', ['signInApplications' => $signInApplications, 'applications' => ! $integrations || $delegated->malformed() ? [] : array_values(array_filter(
            $applications->forSubject((string) $request->user()->getAuthIdentifier()),
            fn (array $application): bool => $delegated->find($application['key']) !== null
                && $this->permissions->canView($request->user(), $application['key']),
        ))]);
    }

    public function index(Request $request, string $application): View
    {
        $input = $this->browseInput($request);
        $subject = $input['subject'] ?? null;
        $state = $subject !== null && $subject !== '' ? $this->transport->send($request, $application,
            ['operation' => 'read', 'subject' => $subject]) : null;

        return $this->page($request, $application, $subject, $state,
            $input['subject_cursor'] ?? null, $input['workspace_cursor'] ?? null,
            $request->session()->get('access_updated') === true,
            (string) ($input['directory_search'] ?? ''), (int) ($input['directory_page'] ?? 1),
            $input['subject_query'] ?? null, $input['workspace_query'] ?? null);
    }

    public function browse(Request $request, string $application): RedirectResponse
    {
        return redirect()->route('auth-manager.applications.access', ['application' => $application, ...$this->browseInput($request)]);
    }

    private function browseInput(Request $request): array
    {
        return $request->validate([
            'subject_cursor' => ['nullable', 'string', 'max:512'],
            'workspace_cursor' => ['nullable', 'string', 'max:512'],
            'subject' => ['nullable', 'string', 'max:191'],
            'directory_search' => ['nullable', 'string', 'max:100'],
            'directory_page' => ['nullable', 'integer', 'min:1', 'max:1000'],
            // Searches, answered by the application within what this actor may see.
            'subject_query' => ['nullable', 'string', $this->searchRule()],
            'workspace_query' => ['nullable', 'string', $this->searchRule()],
        ]);
    }

    /**
     * The searches a write form carried back, so the page it returns to keeps them in force.
     * Only values the contract accepts are kept; anything else is dropped rather than refused, since a
     * stale filter must never block or alter the write itself.
     *
     * @return array{subject_query?: string, workspace_query?: string}
     */
    public static function keptSearches(Request $request): array
    {
        return array_filter(
            ['subject_query' => $request->input('subject_query'), 'workspace_query' => $request->input('workspace_query')],
            fn (mixed $query): bool => DelegatedContract::validQuery($query),
        );
    }

    /** A search the contract accepts: 2 to 100 characters without control characters. */
    private function searchRule(): Closure
    {
        return static function (string $attribute, mixed $value, Closure $fail): void {
            if (! DelegatedContract::validQuery($value)) {
                $fail(__('Search for 2 to 100 characters.'));
            }
        };
    }

    /**
     * Remove this account's access to the application, as far as this actor
     * manages it, and keep the account and its history there.
     *
     * A write like any other: manage permission, a current grant, writes enabled for the application,
     * a recent confirmation and the application's own key, all checked before anything about the
     * account is read. It also needs the person's explicit confirmation, and the application to offer
     * the removal (`allowed_edits.remove`) in a fresh read; otherwise nothing is sent. The application
     * then removes every membership and the administrator flag in the actor's projection, or refuses
     * the whole removal.
     */
    public function remove(Request $request, string $application): RedirectResponse
    {
        $input = $request->validate([
            'subject' => ['required', 'string', 'max:191'],
            'expected_revision' => ['required', 'string', 'max:128'],
            'confirm_removal' => ['accepted'],
        ], ['confirm_removal.accepted' => __('Confirm that you understand what removing this account\'s access does.')]);
        $back = route('auth-manager.applications.access', ['application' => $application, 'subject' => $input['subject'], ...self::keptSearches($request)]);
        $operationId = $this->operationId($request, $back);

        $this->transport->authorizeWrite($request, $application);
        $contract = new DelegatedContract;
        $capabilities = $this->transport->send($request, $application, ['operation' => 'capabilities']);
        $current = $this->transport->send($request, $application, ['operation' => 'read', 'subject' => $input['subject']]);
        if (! $contract->fitsCapabilities($capabilities, $current)) {
            throw new DelegatedAccessException('invalid_response');
        }
        if (! $current['provisioned'] || $current['allowed_edits']['remove'] !== true) {
            return redirect()->to($back)
                ->with('access_failure', __('The application does not offer to remove this account\'s access now. Review its current access.'));
        }

        // The transport treats an answer that does not fit these capabilities as an unknown outcome.
        $this->transport->send($request, $application, [
            'operation' => 'remove', 'subject' => $input['subject'], 'expected_revision' => $input['expected_revision'], ...$operationId,
        ], $capabilities);

        return redirect()->to($back)->with('access_notice', __(self::REMOVED_NOTICE));
    }

    /**
     * Memberships name one of the application's own roles.
     *
     * A membership the application reported as not editable is posted back as it was, from a hidden
     * field; the application refuses an update that changes one. An empty role removes a membership,
     * and dropping one the application reports `removal_effects` for needs `confirm_effects`.
     */
    public function update(Request $request, string $application): RedirectResponse
    {
        $input = $request->validate([
            'subject' => ['required', 'string', 'max:191'],
            'expected_revision' => ['required', 'string', 'max:128'],
            'application_admin' => ['required', 'boolean'],
            'workspaces' => ['sometimes', 'array', 'max:100'],
            'workspaces.*.id' => ['required', 'string', 'max:191', 'distinct:strict'],
            'workspaces.*.role' => ['nullable', 'string', 'max:64'],
            'new_workspace' => ['nullable', 'string', 'max:191'],
            'new_role' => ['nullable', 'string', 'max:64', 'required_with:new_workspace'],
            'confirm_effects' => ['nullable', 'boolean'],
        ]);
        $back = route('auth-manager.applications.access', ['application' => $application, 'subject' => $input['subject'], ...self::keptSearches($request)]);
        $operationId = $this->operationId($request, $back);

        $workspaces = [];
        foreach ($input['workspaces'] ?? [] as $workspace) {
            if (is_string($workspace['role'] ?? null) && $workspace['role'] !== '') {
                $workspaces[] = ['id' => $workspace['id'], 'role' => $workspace['role']];
            }
        }
        if (isset($input['new_workspace']) && $input['new_workspace'] !== '') {
            $workspaces[] = ['id' => $input['new_workspace'], 'role' => (string) $input['new_role']];
        }
        if (count($workspaces) > 100) {
            throw ValidationException::withMessages(['new_workspace' => __('Remove a workspace membership before adding another.')])
                ->redirectTo($back);
        }

        $access = ['application_admin' => (bool) $input['application_admin'], 'workspaces' => $workspaces];
        [$capabilities, $current] = $this->assertRolesAdvertised($request, $application, $input['subject'], $access, $back);
        $this->assertDroppedEffectsConfirmed($current, $access, (bool) ($input['confirm_effects'] ?? false), $back);

        // An answer that does not fit what the application advertised cannot confirm the write: the
        // transport reports it as an unknown outcome, and audits it as one, rather than as success.
        $this->transport->send($request, $application, [
            'operation' => 'update',
            'subject' => $input['subject'],
            'expected_revision' => $input['expected_revision'],
            'access' => $access,
            ...$operationId,
        ], $capabilities);

        return redirect()->to($back)->with('access_updated', true);
    }

    /**
     * Give a grant holder an account in the application: with one workspace membership, or for an
     * account-only application, with the application administrator flag the actor chose.
     *
     * The person must hold a current grant to the application, the
     * application must still advertise provisioning and still report this subject unprovisioned with
     * provisioning allowed, and the role must be one it advertises. The application then creates the
     * account bound to this provider's issuer and the exact subject, and decides everything else.
     *
     * The form says which it is by what it posts: a workspace and role, or `application_admin` and
     * neither. That is checked against the application's capabilities before anybody is looked up.
     */
    public function provision(Request $request, string $application): RedirectResponse
    {
        // Directory holders pick a subject; every other administrator names a
        // person by exact email and gets the same answer whatever the outcome.
        $byEmail = ! $this->permissions->canBrowseDirectory($request->user(), $application);
        // Only the account-only form posts application_admin, and it never defaults it: an empty
        // choice fails `required`. The workspace form validates exactly as it always has.
        $accountOnly = $request->exists('application_admin');
        $input = $request->validate([
            'subject' => [$byEmail ? 'prohibited' : 'required', 'string', 'max:191'],
            'email' => [$byEmail ? 'required' : 'prohibited', 'string', 'email', 'max:255'],
            ...($accountOnly ? [
                'application_admin' => ['required', 'boolean'],
                'new_workspace' => ['prohibited'],
                'new_role' => ['prohibited'],
            ] : [
                'new_workspace' => ['required', 'string', 'max:191'],
                'new_role' => ['required', 'string', 'max:64'],
            ]),
        ]);
        $back = $byEmail
            ? route('auth-manager.applications.access', ['application' => $application, ...self::keptSearches($request)])
            : route('auth-manager.applications.access', ['application' => $application, 'subject' => $input['subject'], ...self::keptSearches($request)]);
        $quietly = fn (): RedirectResponse => redirect()->to($back)->with('access_notice', __(self::EMAIL_PROVISION_NOTICE));
        // Checked before anybody is looked up: a stale form is refused alike whoever it names.
        $operationId = $this->operationId($request, $back);

        $registration = RegisteredApplication::query()->where('key', $application)->where('enabled', true)->firstOrFail();

        // Everything that does not depend on the target is decided before it is looked up: this
        // provider's write checks, the application's authorization of the actor, and the role. What
        // an actor learns from a refusal here is the same whoever they named.
        $this->transport->authorizeWrite($request, $application);
        $capabilities = $this->transport->send($request, $application, ['operation' => 'capabilities']);
        $access = $this->provisionAccess(new DelegatedContract, $capabilities, $input, $accountOnly, $back);

        $person = $byEmail
            ? $this->grantHolders->personByEmail($registration, $input['email'])
            : $this->grantHolders->person($registration, $input['subject']);
        if ($person === null) {
            if ($byEmail) {
                return $quietly();
            }
            throw ValidationException::withMessages(['subject' => __('Choose someone who can sign in to this application.')])
                ->redirectTo($back);
        }

        try {
            return $this->provisionPerson($request, $application, $person, $capabilities, $access, $operationId, $byEmail, $back, $quietly);
        } catch (DelegatedAccessException $refusal) {
            // A refusal from here on is about this person: whether they exist there, what the
            // application lets this actor do to them, whether the write went through. The transport
            // has audited it; the actor named somebody by email and is told only what anybody is.
            if ($byEmail) {
                return $quietly();
            }

            throw $refusal;
        }
    }

    /**
     * The access a provisioning request asks for, checked against the application's capabilities.
     *
     * Workspace applications get one membership with an advertised role and no administration, as
     * always. Account-only applications get no memberships and the administrator flag as chosen, and
     * administration only where the capabilities offer it to this actor. None of this depends on the
     * person named, so every refusal here is the same whoever it is.
     *
     * @return array{application_admin: bool, workspaces: list<array{id: string, role: string}>}
     */
    private function provisionAccess(DelegatedContract $contract, array $capabilities, array $input, bool $accountOnly, string $back): array
    {
        if ($contract->accountOnly($capabilities) !== $accountOnly) {
            throw ValidationException::withMessages($accountOnly
                ? ['new_workspace' => __('Choose a workspace and a role.')]
                : ['application_admin' => __('Choose whether the new account is an application administrator.')])->redirectTo($back);
        }

        $access = $accountOnly
            ? ['application_admin' => (bool) $input['application_admin'], 'workspaces' => []]
            : ['application_admin' => false, 'workspaces' => [['id' => $input['new_workspace'], 'role' => $input['new_role']]]];
        if ($access['application_admin'] && ($capabilities['controls']['application_admin'] ?? false) !== true) {
            throw ValidationException::withMessages(['application_admin' => __('The application does not let you create an application administrator.')])->redirectTo($back);
        }
        if (! $contract->rolesAreAdvertised($capabilities, $access)) {
            throw ValidationException::withMessages(['new_role' => __('Choose a role the application offers.')])->redirectTo($back);
        }

        return $access;
    }

    /**
     * @param  array{operation_id: string}  $operationId
     *
     * @throws DelegatedAccessException
     */
    private function provisionPerson(Request $request, string $application, User $person, array $capabilities, array $access, array $operationId, bool $byEmail, string $back, Closure $quietly): RedirectResponse
    {
        $subject = $person->providerSubject();

        $state = $this->transport->send($request, $application, ['operation' => 'read', 'subject' => $subject]);
        if (($capabilities['controls']['provisioning'] ?? false) !== true || $state['provisioned'] || ! $state['allowed_edits']['provision']) {
            if ($byEmail) {
                return $quietly();
            }

            return redirect()->to($back)
                ->with('access_failure', __('The application does not offer to create this account now. Review its current access.'));
        }

        $update = ['operation' => 'update', 'subject' => $subject, 'expected_revision' => null, 'access' => $access, ...$operationId];
        $name = trim((string) $person->name);
        if ($name !== '') {
            // Contact data for the new account, bounded in bytes as the contract bounds it.
            $update['display_name'] = mb_strcut($name, 0, 255, 'UTF-8');
        }
        // A misfit answer is an unknown outcome from the transport, caught by provision(): the uniform
        // notice by email, an unknown outcome otherwise.
        $this->transport->send($request, $application, $update, $capabilities);

        return $byEmail ? $quietly() : redirect()->to($back)->with('access_updated', true);
    }

    /**
     * Every membership this update adds or changes names a role the application advertises.
     *
     * A membership kept exactly as the application reports it is not checked: it may hold a role the
     * application has since retired, posted back unchanged from a hidden field, and that must not
     * block saving anything else. The application still refuses an update that changes one.
     *
     * @return array{0: array<string, mixed>, 1: array<string, mixed>} the capabilities it checked against (for the update's answer) and the fresh read
     */
    private function assertRolesAdvertised(Request $request, string $application, string $subject, array $access, string $back): array
    {
        $contract = new DelegatedContract;
        $capabilities = $this->transport->send($request, $application, ['operation' => 'capabilities']);
        $current = $this->transport->send($request, $application, ['operation' => 'read', 'subject' => $subject]);
        if (! $contract->fitsCapabilities($capabilities, $current)) {
            throw new DelegatedAccessException('invalid_response');
        }
        // An account-only application has no workspaces, so there is no membership to keep or send.
        if ($contract->accountOnly($capabilities) && $access['workspaces'] !== []) {
            throw ValidationException::withMessages(['workspaces' => __('This application has no workspaces.')])->redirectTo($back);
        }

        $kept = [];
        foreach ($current['access']['workspaces'] ?? [] as $membership) {
            $kept[$membership['id']."\0".$membership['role']] = true;
        }
        $changed = [...$access, 'workspaces' => array_values(array_filter($access['workspaces'],
            fn (array $membership): bool => ! isset($kept[$membership['id']."\0".$membership['role']])))];

        if (! $contract->rolesAreAdvertised($capabilities, $changed)) {
            throw ValidationException::withMessages(['workspaces' => __('Choose roles the application offers.')])->redirectTo($back);
        }

        return [$capabilities, $current];
    }

    /**
     * Dropping a membership the application says takes other records with it (`removal_effects`) needs
     * the person's explicit confirmation, as a removal does.
     *
     * Judged against the fresh read, not the form: a membership that started disclosing effects after
     * the form was shown is refused here and shown again with them. One that stopped disclosing them
     * changed the revision, so the application refuses the stale write itself.
     */
    private function assertDroppedEffectsConfirmed(array $current, array $access, bool $confirmed, string $back): void
    {
        $kept = array_column($access['workspaces'], 'id');
        foreach ($current['access']['workspaces'] ?? [] as $membership) {
            if (isset($membership['removal_effects']) && ! in_array($membership['id'], $kept, true) && ! $confirmed) {
                throw ValidationException::withMessages(['confirm_effects' => __('Confirm that you understand what removing a workspace membership also removes.')])
                    ->redirectTo($back);
            }
        }
    }

    /**
     * A write's `operation_id`, as the form that asked for it posted it back.
     *
     * Each write form carries one minted when it was rendered, so a resubmission of that form (a double
     * click, a browser retry) is the same operation and the application answers it from its receipt
     * rather than applying it again. The application keeps operations apart per actor, so one posted
     * by someone else cannot reach another person's.
     *
     * @return array{operation_id: string}
     */
    private function operationId(Request $request, string $back): array
    {
        $operationId = $request->input('operation_id');
        if (! DelegatedContract::validOperationId($operationId)) {
            throw ValidationException::withMessages(['operation_id' => __('This form is out of date. Review current access and make the change again.')])
                ->redirectTo($back);
        }

        return ['operation_id' => $operationId];
    }

    /** The invitation link flashed, encrypted, after an email failed; null when absent or unreadable. */
    private function flashedLink(Request $request): ?string
    {
        $sealed = $request->session()->get('invitation_link');
        if (! is_string($sealed)) {
            return null;
        }
        try {
            return Crypt::decryptString($sealed);
        } catch (DecryptException) {
            return null;
        }
    }

    private function page(Request $request, string $application, ?string $subject = null,
        ?array $state = null, ?string $subjectCursor = null, ?string $workspaceCursor = null,
        bool $saved = false, string $directorySearch = '', int $directoryPage = 1,
        ?string $subjectQuery = null, ?string $workspaceQuery = null): View
    {
        // The query goes to the application, which matches it within this actor's scope exactly as it
        // lists without one, and binds its cursors to it.
        $searches = array_filter(['subject_query' => $subjectQuery, 'workspace_query' => $workspaceQuery], fn ($value) => $value !== null);
        $contract = new DelegatedContract;
        $capabilities = $this->transport->send($request, $application, ['operation' => 'capabilities']);
        // An account-only application has no workspaces to list, so it is not asked for them. Anything
        // it reports that only a workspace application could is refused rather than rendered.
        $accountOnly = $contract->accountOnly($capabilities);
        if ($state !== null && ! $contract->fitsCapabilities($capabilities, $state)) {
            throw new DelegatedAccessException('invalid_response');
        }
        $subjects = $this->transport->send($request, $application, array_filter(
            ['operation' => 'subjects', 'limit' => 50, 'cursor' => $subjectCursor, 'query' => $searches['subject_query'] ?? null],
            fn ($value) => $value !== null));
        $workspaces = $accountOnly ? ['workspaces' => [], 'next_cursor' => null] : $this->transport->send($request, $application, array_filter(
            ['operation' => 'workspaces', 'limit' => 50, 'cursor' => $workspaceCursor, 'query' => $searches['workspace_query'] ?? null],
            fn ($value) => $value !== null));
        $registration = RegisteredApplication::query()->where('key', $application)->firstOrFail();

        // The picker discloses grant holders across every workspace, so it needs the separate
        // directory permission as well as the application answering capabilities and advertising
        // provisioning. Without it, a manager names a person by exact email instead.
        $provisioning = ($capabilities['controls']['provisioning'] ?? false) === true;
        $actor = $request->user();
        $directory = $provisioning && $this->permissions->canBrowseDirectory($actor, $application)
            ? $this->grantHolders->search($registration, $directorySearch, $directoryPage)
            : null;
        $writes = $this->permissions->canManage($actor, $application) && $this->permissions->writesEnabled($application);
        $invitations = $this->invitations($request, $actor, $application, $provisioning, $capabilities);
        // A hint so the page can disable its writes before a click: each write checks for itself.
        $signInAgain = ($writes || ($invitations['can_invite'] ?? false))
            && RequireRecentPasskeyAuthentication::applicationAccessUntil($request, $actor) === null
            ? $this->signInAgain($request, $actor) : null;

        return view('applications.access', [
            'application' => $registration, 'accountOnly' => $accountOnly,
            'capabilities' => $capabilities, 'subjects' => $subjects, 'workspaces' => $workspaces,
            'subject' => $subject, 'state' => $state, 'saved' => $saved,
            'directory' => $directory, 'directorySearch' => $directorySearch, 'searches' => $searches,
            'writes' => $writes, 'provisionByEmail' => $provisioning && $writes && $directory === null,
            'invitations' => $invitations, 'signInAgain' => $signInAgain,
        ]);
    }

    /**
     * Where Sign in again goes from this page, and the upstream provider it continues with.
     *
     * @return array{href: string, upstream: string|null}
     */
    private function signInAgain(Request $request, User $actor): array
    {
        return [
            'href' => route('auth-manager.sign-in-again', ['purpose' => FreshSignIn::APP_ACCESS, 'return' => $request->getRequestUri()], absolute: false),
            'upstream' => app(FederationPolicy::class)->required($actor)?->provider?->display_name,
        ];
    }

    /**
     * The invitations panel, for people the list allows `view` or `manage` here; null otherwise or
     * while invitations are switched off. Only this application's invitations are listed.
     *
     * `groups` holds the names of the access groups an invitation can name, by id, for a provider
     * administrator; null for anyone else, who may neither choose them nor see their names.
     *
     * @return array{list: Collection<int, AccessInvitation>, groups: array<int, string>|null, can_invite: bool, can_edit: bool, form: bool, link: string|null, unavailable: string|null}|null
     */
    private function invitations(Request $request, User $actor, string $application, bool $provisioning, array $capabilities): ?array
    {
        if (! $this->permissions->invitationsEnabled() || ! $this->permissions->canSeeInvitations($actor, $application)) {
            return null;
        }
        $canInvite = $this->permissions->canInvite($actor, $application);
        $unavailable = match (true) {
            ! $provisioning => __('The application does not accept new accounts from this provider, so invitations to it are unavailable.'),
            ! $this->permissions->writesEnabled($application) => __('Access changes are switched off for this application, so invitations to it are unavailable.'),
            ! AccessInvitationService::mailDelivers() => __(AccessInvitationController::MAIL_UNCONFIGURED),
            default => null,
        };

        // Every pending invitation, however many, so each can still be revoked or resent; then the
        // newest 50 others as history.
        $pending = fn ($query) => $query->whereNull('accepted_at')->whereNull('revoked_at')->where('expires_at', '>', now());
        // Only those within the application's scope for this actor: {@see AccessInvitation::scopeVisibleTo()}.
        // Invitations the application requested for itself are its own to list and manage; a sign-up
        // link belongs to the person who asked for it, and is nobody's to list.
        $scoped = fn () => AccessInvitation::query()->where('application', $application)->whereNull('requesting_client_id')->where('registration', false)
            ->visibleTo($actor, $capabilities)->with(['inviter', 'latestMail'])->latest('id');
        $list = $scoped()->where($pending)->get()->concat($scoped()->whereNot($pending)->limit(50)->get());

        return [
            'list' => $list, 'link' => $this->flashedLink($request),
            'groups' => app(InvitationGroups::class)->mayChoose($actor) ? AccessGroup::query()->orderBy('name')->pluck('name', 'id')->all() : null,
            'can_invite' => $canInvite, 'can_edit' => $canInvite && $this->permissions->writesEnabled($application), 'form' => $canInvite && $unavailable === null, 'unavailable' => $canInvite ? $unavailable : null,
        ];
    }
}
