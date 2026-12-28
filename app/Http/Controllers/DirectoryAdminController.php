<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\Auth\Models\PasskeyCredential;
use BWH\AuthManager\Models\EmergencyAccessDesignation;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessGroupHierarchy;
use BWH\AuthManager\Services\DirectoryAdminService;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use BWH\AuthManager\Services\Federation\SignInRules;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Support\ProviderSubjects;
use Closure;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;
use Illuminate\Validation\Rules\Password;
use Illuminate\Validation\ValidationException;

class DirectoryAdminController extends Controller
{
    public function __construct(private readonly DirectoryAdminService $directory) {}

    /** Rows per page when a request names none, and the most one request may ask for. */
    public const PER_PAGE = 50;

    public const MAX_PER_PAGE = 100;

    /**
     * One page of the directory, newest filter first: a name or email fragment (or an exact
     * subject), a status, a group (with the members of groups nested in it, unless `direct`), or
     * one subject for a relying application's deep link. Each
     * page costs a fixed number of queries however many people the directory holds.
     */
    public function index(Request $request): JsonResponse
    {
        $input = $request->validate([
            'search' => ['nullable', 'string', 'max:255'],
            'status' => ['nullable', 'string', Rule::in(['active', 'disabled', 'administrators'])],
            'group' => ['nullable', 'integer', 'min:1'],
            'direct' => ['nullable', 'boolean'],
            'subject' => ['nullable', 'string', 'max:64'],
            'page' => ['nullable', 'integer', 'min:1', 'max:100000'],
            'per_page' => ['nullable', 'integer', 'min:1', 'max:'.self::MAX_PER_PAGE],
        ]);

        // A client of a registered application is decided by that application's access list.
        $registered = DB::connection(config('passport.connection'))
            ->table('registered_application_clients')
            ->join('registered_applications', 'registered_applications.id', '=', 'registered_application_clients.registered_application_id')
            ->pluck('registered_applications.key', 'registered_application_clients.oauth_client_id');
        $clients = PassportClient::query()
            ->where('revoked', false)
            ->orderBy('name')
            ->get(['id', 'name'])
            ->map(static fn (PassportClient $client): array => [
                'id' => (string) $client->getKey(),
                'name' => $client->name,
                'application_key' => $registered[(string) $client->getKey()] ?? null,
            ])
            ->values();

        $query = User::query()->orderBy('name')->orderBy('id');
        $this->filter($query, $input);
        $page = $query->paginate((int) ($input['per_page'] ?? self::PER_PAGE), ['*'], 'page', (int) ($input['page'] ?? 1));
        /** @var list<User> $people */
        $people = array_values($page->items());

        return response()->json([
            'users' => $this->userPayloads($people),
            'clients' => $clients,
            'password_reset_available' => (bool) config('auth-manager.sign_in.password_reset'),
            'pagination' => [
                'page' => $page->currentPage(),
                'per_page' => $page->perPage(),
                'total' => $page->total(),
                'last_page' => $page->lastPage(),
            ],
        ]);
    }

    public function show(User $user): JsonResponse
    {
        return response()->json(['user' => $this->userPayload($user)]);
    }

    /** @return list<string|Password|Closure> */
    private static function passwordRules(): array
    {
        return ['required', 'string', 'confirmed', 'max:72', Password::min((int) config('auth-manager.password_min_length')), static function (string $attribute, mixed $value, Closure $fail): void {
            // The bcrypt input limit counts bytes even for multibyte passwords.
            if (is_string($value) && strlen($value) > 72) {
                $fail(__('The password must use at most 72 UTF-8 bytes.'));
            }
        }];
    }

    /**
     * One address, one account, apart from capitalization: refuses an address another account,
     * deleted or not, already holds (User::emailKey()). The unique index on the key backs this.
     */
    private static function addressUnused(?User $except = null): Closure
    {
        return static function (string $attribute, mixed $value, Closure $fail) use ($except): void {
            if (! is_string($value)) {
                return;
            }
            $taken = User::withTrashed()->whereEmailKey($value)
                ->when($except !== null, static fn ($query) => $query->whereKeyNot($except->getKey()))
                ->exists();
            if ($taken) {
                $fail(__('The email has already been taken.'));

                return;
            }
            // Another spelling of a mailbox someone already signs in with would be a second account
            // for the same person (User::mailboxKey()).
            $mailbox = User::mailboxKey($value);
            if ($mailbox !== null && User::query()->where('mailbox_key', $mailbox)->whereNull('merged_into_id')
                ->when($except !== null, static fn ($query) => $query->whereKeyNot($except->getKey()))
                ->exists()) {
                $fail(__('This address reaches the same mailbox as an existing account. Use that account instead.'));
            }
        };
    }

    public function store(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'email', 'max:255', self::addressUnused()],
            'password' => self::passwordRules(),
            'enabled' => ['required', 'boolean'],
            'client_ids' => ['present', 'array', 'max:100'],
            'client_ids.*' => ['string', 'uuid', 'distinct'],
        ]);

        $actor = $this->actor($request);
        $user = $this->directory->create($request, $actor, [
            'name' => $validated['name'],
            'email' => $validated['email'],
            'password' => $validated['password'],
            'enabled' => $validated['enabled'],
            'client_ids' => $validated['client_ids'],
        ]);

        // An administrator typed the address, so nothing proves it yet. Ask the mailbox, after the
        // account has committed. The account stands even when the mail fails or the account is
        // disabled; the administrator can send the link again from the person's page.
        $proofSent = $user->canLogin();
        if ($proofSent) {
            try {
                $user = $this->directory->sendEmailProof($request, $actor, $user);
            } catch (ValidationException) {
                $proofSent = false;
            }
        }

        return response()->json(['user' => $this->userPayload($user), 'email_proof_sent' => $proofSent], 201);
    }

    public function updateName(Request $request, User $user): JsonResponse
    {
        $validated = $request->validate([
            'name' => ['required', 'string', 'max:255'],
        ]);

        $updated = $this->directory->changeName(
            $request,
            $this->actor($request),
            $user,
            $validated['name'],
        );

        return response()->json(['user' => $this->userPayload($updated)]);
    }

    public function updateEmail(Request $request, User $user): JsonResponse
    {
        $validated = $request->validate([
            'email' => [
                'required',
                'email',
                'max:255',
                self::addressUnused($user),
            ],
        ]);

        $actor = $this->actor($request);
        $updated = $this->directory->changeEmail($request, $actor, $user, $validated['email']);
        $redirect = $this->signOutIfEnded($request, $actor, $updated);

        return response()->json(['user' => $this->userPayload($updated), 'redirect' => $redirect]);
    }

    public function disable(Request $request, User $user): JsonResponse
    {
        $updated = $this->directory->disable($request, $this->actor($request), $user, $this->expectedRevision($request));

        return response()->json(['user' => $this->userPayload($updated)]);
    }

    public function updateAdministrator(Request $request, User $user): JsonResponse
    {
        $input = $request->validate([
            'administrator' => ['required', 'boolean'],
            'expected_revision' => ['required', 'string', 'size:64', 'regex:/^[a-f0-9]+$/D'],
        ]);
        $actor = $this->actor($request);
        $updated = $this->directory->changeAdministrator($request, $actor, $user, $input['administrator'], $input['expected_revision']);
        $redirect = $this->signOutIfEnded($request, $actor, $updated);

        return response()->json(['user' => $this->userPayload($updated), 'redirect' => $redirect]);
    }

    /** Where to send an administrator whose change to their own account ended this session, or null. */
    private function signOutIfEnded(Request $request, User $actor, User $updated): ?string
    {
        if ($updated->id !== $actor->id || (int) $updated->credential_version === (int) $actor->credential_version) {
            return null;
        }
        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return route('auth-manager.login');
    }

    public function enable(Request $request, User $user): JsonResponse
    {
        $updated = $this->directory->enable($request, $this->actor($request), $user);

        return response()->json(['user' => $this->userPayload($updated)]);
    }

    public function resetPassword(Request $request, User $user): JsonResponse
    {
        $validated = $request->validate([
            'password' => self::passwordRules(),
        ]);

        $updated = $this->directory->resetPassword(
            $request,
            $this->actor($request),
            $user,
            $validated['password'],
        );

        return response()->json(['user' => $this->userPayload($updated)]);
    }

    public function removePasskeys(Request $request, User $user): JsonResponse
    {
        $updated = $this->directory->removePasskeys($request, $this->actor($request), $user, $this->expectedRevision($request));

        return response()->json(['user' => $this->userPayload($updated)]);
    }

    public function sendRecovery(Request $request, User $user): JsonResponse
    {
        $updated = $this->directory->sendRecovery($request, $this->actor($request), $user);

        return response()->json(['user' => $this->userPayload($updated)]);
    }

    public function sendEmailProof(Request $request, User $user): JsonResponse
    {
        $updated = $this->directory->sendEmailProof($request, $this->actor($request), $user);

        return response()->json(['user' => $this->userPayload($updated)]);
    }

    public function updateEmailConfirmation(Request $request, User $user): JsonResponse
    {
        $validated = $request->validate([
            'confirmed' => ['required', 'boolean:strict'],
            'expected_revision' => ['required'],
        ]);
        $updated = $this->directory->setEmailConfirmed($request, $this->actor($request), $user, $validated['confirmed'], (string) $this->expectedRevision($request));

        return response()->json(['user' => $this->userPayload($updated)]);
    }

    public function destroy(Request $request, User $user): JsonResponse
    {
        $tombstone = $this->directory->tombstone($request, $this->actor($request), $user, $this->expectedRevision($request));

        return response()->json([
            'tombstone' => [
                'id' => $tombstone->public_id,
                'subject' => $tombstone->providerSubject(),
                'tombstoned_at' => $tombstone->tombstoned_at->toISOString(),
                'purge_after' => $tombstone->purge_after->toISOString(),
                'expected_application_count' => $tombstone->clients->count(),
            ],
        ], 202);
    }

    public function grantClient(Request $request, User $user, PassportClient $client): JsonResponse
    {
        $updated = $this->directory->grantClient(
            $request,
            $this->actor($request),
            $user,
            $client,
        );

        return response()->json(['user' => $this->userPayload($updated)]);
    }

    public function revokeClient(Request $request, User $user, PassportClient $client): JsonResponse
    {
        $updated = $this->directory->revokeClient(
            $request,
            $this->actor($request),
            $user,
            $client,
        );

        return response()->json(['user' => $this->userPayload($updated)]);
    }

    /**
     * @param  Builder<User>  $query
     * @param  array<string, mixed>  $input
     */
    private function filter(Builder $query, array $input): void
    {
        $search = trim((string) ($input['search'] ?? ''));
        if ($search !== '') {
            // Folded by the database on both sides, so a term always matches the text it copies.
            // SQLite's lower() folds only ASCII; MariaDB's folds by the column's collation.
            $term = '%'.str_replace(['!', '%', '_'], ['!!', '!%', '!_'], $search).'%';
            $query->where(function (Builder $match) use ($search, $term): void {
                $match->whereRaw("lower(name) like lower(?) escape '!'", [$term])
                    ->orWhereRaw("lower(email) like lower(?) escape '!'", [$term]);
                if (ProviderSubjects::valid($search)) {
                    $match->orWhere(fn (Builder $subject) => $subject->whereProviderSubject($search));
                }
            });
        }

        $subject = $input['subject'] ?? null;
        if (is_string($subject) && $subject !== '') {
            $query->whereProviderSubject($subject);
        }

        if (isset($input['group'])) {
            // Members through a nested group are members too, unless only the group's own are asked for.
            $group = (int) $input['group'];
            $query->whereIn('id', DB::table('access_group_members')
                ->whereIn('access_group_id', ($input['direct'] ?? false) ? [$group] : app(AccessGroupHierarchy::class)->withNested([$group]))
                ->select('subject'));
        }

        // The same rule as User::canLogin() for everyone but test logins, which the badge
        // still reports exactly.
        match ($input['status'] ?? null) {
            'active' => $query->whereNull('disabled_at')
                ->where(fn (Builder $roles) => $this->whereHasRole($roles, 'user')->orWhere(fn (Builder $admin) => $this->whereHasRole($admin, 'admin'))),
            'disabled' => $query->where(fn (Builder $inactive) => $inactive->whereNotNull('disabled_at')
                ->orWhere(fn (Builder $roles) => $roles->whereNot(fn (Builder $user) => $this->whereHasRole($user, 'user'))
                    ->whereNot(fn (Builder $admin) => $this->whereHasRole($admin, 'admin')))),
            'administrators' => $this->whereHasRole($query, 'admin'),
            default => null,
        };
    }

    /**
     * Rows whose comma-separated role list holds this role, matched as roleNames() reads it.
     *
     * @param  Builder<User>  $query
     * @return Builder<User>
     */
    private function whereHasRole(Builder $query, string $role): Builder
    {
        return $query->where(function (Builder $roles) use ($role): void {
            $column = "replace(lower(coalesce(user_role, '')), ' ', '')";
            $roles->whereRaw("{$column} = ?", [$role])
                ->orWhereRaw("{$column} like ?", [$role.',%'])
                ->orWhereRaw("{$column} like ?", ['%,'.$role])
                ->orWhereRaw("{$column} like ?", ['%,'.$role.',%']);
        });
    }

    private function actor(Request $request): User
    {
        /** @var User $actor */
        $actor = $request->user();

        return $actor;
    }

    private function expectedRevision(Request $request): ?string
    {
        return $request->validate(['expected_revision' => ['sometimes', 'required', 'string', 'size:64', 'regex:/^[a-f0-9]+$/D']])['expected_revision'] ?? null;
    }

    /**
     * @return array{
     *     id:int,
     *     subject:string,
     *     name:string,
     *     email:string,
     *     email_verified:bool,
     *     email_bounced_at:?string,
     *     email_bounce_reason:?string,
     *     status:'active'|'disabled'|'merged',
     *     merged_into:array{id:int, name:string, email:string}|null,
     *     roles:list<string>,
     *     administration_revision:string,
     *     disabled_at:?string,
     *     last_login_date:?string,
     *     passkey_count:int,
     *     client_ids:list<string>,
     *     direct_client_ids:list<string>,
     *     group_ids:list<int>,
     *     inherited_group_ids:list<int>,
     *     opted_out_group_ids:list<int>
     * }
     */
    private function userPayload(User $user): array
    {
        return $this->userPayloads([$user])[0];
    }

    /**
     * Payloads for a page of people, from a fixed number of queries in all rather than several per person.
     *
     * @param  list<User>  $users
     * @return list<array{
     *     id:int,
     *     subject:string,
     *     name:string,
     *     email:string,
     *     email_verified:bool,
     *     email_bounced_at:?string,
     *     email_bounce_reason:?string,
     *     status:'active'|'disabled'|'merged',
     *     merged_into:array{id:int, name:string, email:string}|null,
     *     roles:list<string>,
     *     administration_revision:string,
     *     disabled_at:?string,
     *     last_login_date:?string,
     *     passkey_count:int,
     *     client_ids:list<string>,
     *     direct_client_ids:list<string>,
     *     group_ids:list<int>,
     *     inherited_group_ids:list<int>,
     *     opted_out_group_ids:list<int>,
     *     linked_identities:list<array<string, mixed>>,
     *     requires_upstream:bool,
     *     emergency_access:bool
     * }>
     */
    private function userPayloads(array $users): array
    {
        if ($users === []) {
            return [];
        }

        $ids = array_map(static fn (User $user): int => (int) $user->getKey(), $users);
        $grants = DB::table('oauth_client_grants')
            ->join('oauth_clients', 'oauth_clients.id', '=', 'oauth_client_grants.oauth_client_id')
            ->whereIn('oauth_client_grants.subject', $ids)
            ->where('oauth_clients.revoked', false)
            ->orderBy('oauth_client_grants.oauth_client_id')
            ->get(['oauth_client_grants.subject', 'oauth_client_grants.oauth_client_id', 'oauth_client_grants.direct'])
            ->groupBy(static fn (object $grant): int => (int) $grant->subject);
        $groups = DB::table('access_group_members')
            ->whereIn('subject', $ids)
            ->orderBy('access_group_id')
            ->get(['subject', 'access_group_id'])
            ->groupBy(static fn (object $member): int => (int) $member->subject);
        // One read of the nesting for the whole page: groups a person is in through a group nested
        // in them, beyond the ones they joined.
        $containing = app(AccessGroupHierarchy::class)->containingEdges();
        $optOuts = DB::table('access_group_opt_outs')
            ->whereIn('subject', $ids)
            ->orderBy('access_group_id')
            ->get(['subject', 'access_group_id'])
            ->groupBy(static fn (object $optOut): int => (int) $optOut->subject);
        $passkeys = PasskeyCredential::query()
            ->whereIn('user_id', $ids)
            ->groupBy('user_id')
            ->selectRaw('user_id, count(*) as aggregate')
            ->pluck('aggregate', 'user_id');
        $administrators = app(ProviderAdministrators::class);
        $bounces = self::bounceReasons($users);
        // Federation (docs/federation.md): a list in every contract, empty while nothing is linked.
        $links = app(LinkedIdentities::class)->payloads($ids);
        $emergency = EmergencyAccessDesignation::query()->whereIn('user_id', $ids)->pluck('user_id')
            ->map(static fn (mixed $id): int => (int) $id)->all();

        // Merged accounts name the one that was kept (docs/identity-merges.md).
        $kept = User::query()->whereKey(array_values(array_filter(array_map(static fn (User $user): mixed => $user->getAttribute('merged_into_id'), $users))))->get()->keyBy('id');

        // Batched display hint only. FederationPolicy::required rechecks each protected action.
        $required = app(SignInRules::class)->requiredAmong(array_values(array_map(static fn (User $user): string => (string) $user->email, $users)));

        return array_map(static function (User $user) use ($kept, $required, $grants, $groups, $containing, $optOuts, $passkeys, $administrators, $bounces, $links, $emergency): array {
            $id = (int) $user->getKey();
            $own = $grants->get($id, collect());
            $joined = $groups->get($id, collect())->map(static fn (object $member): int => (int) $member->access_group_id)->values()->all();

            return [
                'id' => $id,
                'subject' => $user->providerSubject(),
                'name' => $user->name,
                'email' => $user->email,
                // Whether the person proved they receive mail at this address (EmailProof), the
                // same fact the identity response reports to applications as `email_verified`.
                'email_verified' => $user->email_verified_at !== null,
                // The address hard-bounced mail sent about this account (docs/mail-delivery.md), and
                // the provider's sanitized reason: plain text, for the page to escape.
                'email_bounced_at' => $user->email_bounced_at?->toISOString(),
                'email_bounce_reason' => $bounces[$id] ?? null,
                'status' => $user->isMerged() ? 'merged' : ($user->canLogin() ? 'active' : 'disabled'),
                'merged_into' => ($into = $kept->get($user->getAttribute('merged_into_id'))) instanceof User
                    ? ['id' => (int) $into->getKey(), 'name' => (string) $into->name, 'email' => (string) $into->email] : null,
                'roles' => $user->roleNames(),
                'administration_revision' => $administrators->revision($user),
                'disabled_at' => $user->disabled_at?->toISOString(),
                'last_login_date' => $user->last_login_date?->toISOString(),
                'passkey_count' => (int) ($passkeys[$id] ?? 0),
                'client_ids' => $own->map(static fn (object $grant): string => (string) $grant->oauth_client_id)->values()->all(),
                'direct_client_ids' => $own->filter(static fn (object $grant): bool => (bool) $grant->direct)
                    ->map(static fn (object $grant): string => (string) $grant->oauth_client_id)
                    ->values()
                    ->all(),
                'group_ids' => $joined,
                'inherited_group_ids' => array_values(array_diff(AccessGroupHierarchy::closure($containing, $joined), $joined)),
                'opted_out_group_ids' => $optOuts->get($id, collect())
                    ->map(static fn (object $optOut): int => (int) $optOut->access_group_id)
                    ->values()
                    ->all(),
                'linked_identities' => $links[$id] ?? [],
                'requires_upstream' => ! in_array($id, $emergency, true) && in_array((string) $user->email, $required, true),
                'emergency_access' => in_array($id, $emergency, true),
            ];
        }, $users);
    }

    /**
     * The reason of the newest hard bounce for each flagged account on the page.
     *
     * @param  list<User>  $users
     * @return array<int, string|null>
     */
    private static function bounceReasons(array $users): array
    {
        $flagged = array_values(array_map(static fn (User $user): int => (int) $user->getKey(),
            array_filter($users, static fn (User $user): bool => $user->email_bounced_at !== null)));
        if ($flagged === []) {
            return [];
        }

        $reasons = [];
        foreach (OutboundMailMessage::query()->whereIn('user_id', $flagged)
            ->where('state', OutboundMailMessage::STATE_BOUNCED)->where('bounce_type', OutboundMailMessage::BOUNCE_HARD)
            ->orderByDesc('id')->get(['user_id', 'bounce_reason']) as $message) {
            if (! array_key_exists((int) $message->user_id, $reasons)) {
                $reasons[(int) $message->user_id] = $message->bounce_reason;
            }
        }

        return $reasons;
    }
}
