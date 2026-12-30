<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationAdmission;
use BWH\AuthManager\Models\ApplicationInviteAllowance;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\AccessListAdministration;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\AccessLists\InviteAuthority;
use BWH\AuthManager\Services\AccessLists\InviteCodes;
use BWH\AuthManager\Services\InvitationAgent\InvitationReport;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use Carbon\CarbonImmutable;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;

/** Provider-administrator management of application access lists; see docs/application-access-lists.md. */
class AccessListAdminController extends Controller
{
    public function __construct(
        private readonly ApplicationAccessLists $lists,
        private readonly AccessListAdministration $administration,
        private readonly InviteAuthority $invites,
        private readonly InviteCodes $codes,
        private readonly AccessInvitationService $invitations,
    ) {}

    /** Create an invite code; the code itself is in this response only. */
    public function storeCode(Request $request, RegisteredApplication $application): JsonResponse
    {
        $input = $request->validate([
            'code' => ['nullable', 'string', 'max:64'],
            'label' => ['nullable', 'string', 'max:120'],
            'max_uses' => ['required', 'integer', 'min:1', 'max:'.InviteCodes::MAX_USES],
            'expires_at' => ['nullable', 'date', 'after:now', 'before:+5 years'],
            'owner' => ['nullable', 'integer', 'min:1'],
            'payload' => ['nullable', 'array', 'max:32'],
        ]);
        $created = $this->codes->create($request, $this->actor($request), $application,
            isset($input['code']) && $input['code'] !== '' ? $input['code'] : null,
            $input['label'] ?? null,
            (int) $input['max_uses'],
            isset($input['expires_at']) ? CarbonImmutable::parse($input['expires_at']) : null,
            isset($input['owner']) ? (int) $input['owner'] : null,
            $input['payload'] ?? null,
        );

        return response()->json([...$this->payload($application), 'created_code' => $created['plaintext']], 201);
    }

    public function revokeCode(Request $request, RegisteredApplication $application, ApplicationInviteCode $code): JsonResponse
    {
        $this->codes->revoke($request, $this->actor($request), $application, $code);

        return response()->json($this->payload($application));
    }

    /** Every registered application and how many entries its access list has. */
    public function applications(): JsonResponse
    {
        return response()->json([
            'applications' => RegisteredApplication::query()->orderBy('name')->orderBy('key')->get()
                ->map(fn (RegisteredApplication $application): array => [
                    'key' => $application->key,
                    'name' => $application->name,
                    'entry_count' => $this->lists->entries($application)->count(),
                ])->values(),
        ]);
    }

    public function index(RegisteredApplication $application): JsonResponse
    {
        return response()->json($this->payload($application));
    }

    /** Read first admissions separately from the editable access list. No invitation links or addresses. */
    public function referrals(RegisteredApplication $application): JsonResponse
    {
        return response()->json(app(InvitationReport::class)->read($application))->header('Cache-Control', 'private, no-store');
    }

    public function previewCleanup(Request $request, RegisteredApplication $application): JsonResponse
    {
        return response()->json($this->administration->cleanup($request, $this->actor($request), $application))
            ->header('Cache-Control', 'private, no-store');
    }

    public function cleanup(Request $request, RegisteredApplication $application): JsonResponse
    {
        $input = $request->validate(['revision' => ['required', 'string', 'size:64']]);
        $result = $this->administration->cleanup($request, $this->actor($request), $application, $input['revision']);

        return response()->json([...$this->payload($application), 'removed' => $result['removed']]);
    }

    public function update(Request $request, RegisteredApplication $application): JsonResponse
    {
        $input = $request->validate([
            'verb' => ['sometimes', 'string', Rule::in(ApplicationAccessEntry::VERBS)],
            'principal' => ['required', 'string', Rule::in(ApplicationAccessEntry::PRINCIPALS)],
            'effect' => ['required', 'string', Rule::in(ApplicationAccessEntry::EFFECTS)],
            'group_id' => ['nullable', 'required_if:principal,group', 'prohibited_unless:principal,group', 'integer', 'min:1'],
            'subject' => ['nullable', 'required_if:principal,person', 'prohibited_unless:principal,person', 'integer', 'min:1'],
        ]);
        $result = $this->administration->setEntry(
            $request,
            $this->actor($request),
            $application,
            $input['principal'],
            $input['effect'],
            isset($input['group_id']) ? (int) $input['group_id'] : null,
            isset($input['subject']) ? (int) $input['subject'] : null,
            $input['verb'] ?? ApplicationAccessEntry::VERB_ACCESS,
        );

        return response()->json([
            ...$this->payload($application),
            'changed' => ['granted' => $result['granted'], 'revoked' => $result['revoked']],
        ]);
    }

    public function destroy(Request $request, RegisteredApplication $application, ApplicationAccessEntry $entry): JsonResponse
    {
        $result = $this->administration->removeEntry($request, $this->actor($request), $application, $entry);

        return response()->json([...$this->payload($application), 'changed' => $result]);
    }

    /** Every registered application and whether this person may sign in to it, with the entries that decide. */
    public function personApplications(User $user): JsonResponse
    {
        $applications = RegisteredApplication::query()->orderBy('name')->orderBy('key')->get()->map(function (RegisteredApplication $application) use ($user): array {
            $access = $this->lists->explain($user, $application);
            $own = $access['matching']->firstWhere('principal', ApplicationAccessEntry::PRINCIPAL_PERSON);

            return [
                'key' => $application->key,
                'name' => $application->name,
                'enabled' => $application->enabled,
                'allowed' => $access['allowed'],
                'deciding' => $access['deciding']->map(fn (ApplicationAccessEntry $entry): array => $this->entry($entry))->values()->all(),
                // The person's own entry, set and cleared from their page.
                'own' => $own instanceof ApplicationAccessEntry ? $this->entry($own) : null,
                'invite' => $this->inviteAuthority($application, $user),
                // What the list lets them administer through the application's access pages.
                'administration' => collect(ApplicationAccessEntry::ADMINISTRATION_VERBS)
                    ->filter(fn (string $verb): bool => $this->lists->allows($user, $application, $verb))->values()->all(),
            ];
        });

        return response()->json(['subject' => (string) $user->getKey(), 'applications' => $applications->values()])
            ->header('Cache-Control', 'private, no-store');
    }

    /** The invitations a person receiving their first invitation may send, or null for no limit. */
    public function updateInviteSettings(Request $request, RegisteredApplication $application): JsonResponse
    {
        $input = $request->validate([
            'default_allowance' => [$request->hasAny(['invitation_days', 'return_expired']) ? 'sometimes' : 'present',
                'nullable', 'integer', 'min:0', 'max:'.AccessListAdministration::MAX_ALLOWANCE],
            'invitation_days' => ['sometimes', 'nullable', 'integer', 'min:1', 'max:'.AccessListAdministration::MAX_INVITATION_DAYS],
            'return_expired' => ['sometimes', 'boolean'],
        ]);
        if (array_key_exists('default_allowance', $input)) {
            $default = $input['default_allowance'] === null ? null : (int) $input['default_allowance'];
            $this->administration->setDefaultAllowance($request, $this->actor($request), $application, $default);
        }
        $rules = [];
        if (array_key_exists('invitation_days', $input)) {
            $rules['invitation_days'] = $input['invitation_days'] === null ? null : (int) $input['invitation_days'];
        }
        if (array_key_exists('return_expired', $input)) {
            $rules['return_expired_invites'] = (bool) $input['return_expired'];
        }
        if ($rules !== []) {
            $this->administration->setInvitationRules($request, $this->actor($request), $application, $rules);
        }

        return response()->json($this->payload($application));
    }

    /** Give one person a number of invitations, optionally until a date. */
    public function updateAllowance(Request $request, RegisteredApplication $application, User $user): JsonResponse
    {
        $input = $request->validate([
            'remaining' => ['required', 'integer', 'min:0', 'max:'.AccessListAdministration::MAX_ALLOWANCE],
            'expires_at' => ['nullable', 'date', 'after:now', 'before:+5 years'],
        ]);
        $this->administration->setAllowance($request, $this->actor($request), $application, (int) $user->getKey(), (int) $input['remaining'],
            isset($input['expires_at']) ? CarbonImmutable::parse($input['expires_at']) : null);

        return response()->json($this->payload($application));
    }

    public function destroyAllowance(Request $request, RegisteredApplication $application, User $user): JsonResponse
    {
        $this->administration->removeAllowance($request, $this->actor($request), $application, (int) $user->getKey());

        return response()->json($this->payload($application));
    }

    /** Why one person can, or cannot, sign in to the application. */
    public function effective(RegisteredApplication $application, User $user): JsonResponse
    {
        $explanation = $this->lists->explain($user, $application);

        return response()->json([
            'subject' => (string) $user->getKey(),
            'allowed' => $explanation['allowed'],
            'deciding' => $explanation['deciding']->map(fn (ApplicationAccessEntry $entry): array => $this->entry($entry))->values(),
            'matching' => $explanation['matching']->map(fn (ApplicationAccessEntry $entry): array => $this->entry($entry))->values(),
            'test_login' => $user->isTestLogin(),
            'admission' => $this->admission($application, $user),
            'invite' => $this->inviteAuthority($application, $user),
            'administration' => collect(ApplicationAccessEntry::ADMINISTRATION_VERBS)
                ->filter(fn (string $verb): bool => $this->lists->allows($user, $application, $verb))->values()->all(),
        ]);
    }

    /** @return array{in_force: bool, allowed: bool, error: ?string, has_access: bool, deciding: list<array<string, mixed>>, allowance: ?array{remaining: int, expires_at: ?string, from_default: bool}, administrator: bool} */
    private function inviteAuthority(RegisteredApplication $application, User $user): array
    {
        $invite = $this->invites->explain($user, $application);

        return [
            ...$invite,
            'deciding' => $invite['deciding']->map(fn (ApplicationAccessEntry $entry): array => $this->entry($entry))->values()->all(),
            // From the provider's own pages a provider administrator is never limited.
            'administrator' => $user->hasRole('admin'),
        ];
    }

    /** @return array{source: string, invited_by: ?string, admitted_at: string}|null */
    private function admission(RegisteredApplication $application, User $user): ?array
    {
        $admission = ApplicationAdmission::query()
            ->where('registered_application_id', $application->getKey())
            ->where('subject', $user->getKey())
            ->first();

        return $admission === null ? null : [
            'source' => $admission->source,
            'invited_by' => $admission->invited_by === null ? null : User::withTrashed()->whereKey($admission->invited_by)->value('name'),
            'admitted_at' => $admission->admitted_at->toIso8601String(),
        ];
    }

    /** @return array<string, mixed> */
    private function payload(RegisteredApplication $application): array
    {
        $fresh = $application->fresh() ?? $application;

        return [
            'application' => [
                'key' => $fresh->key,
                'name' => $fresh->name,
                'client_ids' => $this->lists->clientIds($fresh),
            ],
            'entries' => $this->lists->entries($fresh)->map(fn (ApplicationAccessEntry $entry): array => $this->entry($entry))->values(),
            'invite' => [
                'in_force' => $this->invites->inForce($fresh),
                'default_allowance' => $fresh->default_invite_allowance,
                'invitation_days' => $fresh->invitation_days,
                'default_invitation_days' => $this->invitations->expiresAfterDays(),
                'return_expired' => $fresh->return_expired_invites,
                'entries' => $this->lists->entries($fresh, ApplicationAccessEntry::VERB_INVITE)->map(fn (ApplicationAccessEntry $entry): array => $this->entry($entry))->values(),
                'allowances' => $this->allowances($fresh),
            ],
            // Delegated administration through the application's access pages, each entry with its verb.
            'administration' => [
                'entries' => collect([...ApplicationAccessEntry::ADMINISTRATION_VERBS, ApplicationAccessEntry::VERB_OFFER_GROUP])
                    ->flatMap(fn (string $verb) => $this->lists->entries($fresh, $verb))
                    ->map(fn (ApplicationAccessEntry $entry): array => $this->entry($entry))->values(),
            ],
            'codes' => $this->inviteCodes($fresh),
        ];
    }

    /** @return list<array<string, mixed>> */
    private function inviteCodes(RegisteredApplication $application): array
    {
        $codes = ApplicationInviteCode::query()
            ->where('registered_application_id', $application->getKey())
            ->orderBy('personal') // Personal links after the application's own codes.
            ->orderByDesc('id')
            ->limit(200)
            ->get();
        $names = User::withTrashed()->whereKey($codes->pluck('owner')->merge($codes->pluck('created_by'))->filter()->unique()->values()->all())
            ->pluck('name', 'id');

        return $codes->map(static fn (ApplicationInviteCode $code): array => [
            'id' => $code->id,
            'hint' => $code->hint,
            'label' => $code->label,
            'owner' => $code->owner === null ? null : ['subject' => (string) $code->owner, 'name' => $names[$code->owner] ?? null],
            'max_uses' => $code->max_uses,
            'uses' => $code->uses,
            'expires_at' => $code->expires_at?->toIso8601String(),
            'revoked_at' => $code->revoked_at?->toIso8601String(),
            'unavailable' => $code->unavailable(),
            'created_by' => $code->created_by === null ? null : ($names[$code->created_by] ?? null),
            'created_at' => $code->created_at?->toIso8601String(),
            'payload' => $code->payload,
        ])->values()->all();
    }

    /** @return list<array{subject: string, label: ?string, remaining: int, expires_at: ?string, expired: bool, issued_by: ?string}> */
    private function allowances(RegisteredApplication $application): array
    {
        $allowances = ApplicationInviteAllowance::query()
            ->where('registered_application_id', $application->getKey())
            ->orderBy('id')
            ->limit(500)
            ->get();
        $names = User::withTrashed()->whereKey($allowances->pluck('subject')->merge($allowances->pluck('issued_by'))->filter()->unique()->values()->all())
            ->pluck('name', 'id');

        return $allowances->map(static fn (ApplicationInviteAllowance $allowance): array => [
            'subject' => (string) $allowance->subject,
            'label' => $names[$allowance->subject] ?? null,
            'remaining' => $allowance->remaining,
            'expires_at' => $allowance->expires_at?->toIso8601String(),
            'expired' => $allowance->expired(),
            'issued_by' => $allowance->issued_by === null ? null : ($names[$allowance->issued_by] ?? null),
        ])->values()->all();
    }

    /** @return array<string, mixed> */
    private function entry(ApplicationAccessEntry $entry): array
    {
        $label = match ($entry->principal) {
            ApplicationAccessEntry::PRINCIPAL_EVERYONE => __('Everyone'),
            ApplicationAccessEntry::PRINCIPAL_ALL_USERS => __('Authenticated Users'),
            ApplicationAccessEntry::PRINCIPAL_ADMINISTRATORS => __('Administrators'),
            ApplicationAccessEntry::PRINCIPAL_GROUP => AccessGroup::query()->whereKey($entry->access_group_id)->value('name'),
            default => User::withTrashed()->whereKey($entry->subject)->value('name'),
        };

        return [
            ...$this->administration->describe($entry),
            'label' => $label,
            'created_by' => $entry->created_by === null ? null : (string) $entry->created_by,
            'created_at' => $entry->created_at?->toIso8601String(),
        ];
    }

    private function actor(Request $request): User
    {
        /** @var User $actor */
        $actor = $request->user();

        return $actor;
    }
}
