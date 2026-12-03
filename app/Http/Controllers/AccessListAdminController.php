<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationAdmission;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\AccessListAdministration;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;

/** Provider-administrator management of application access lists; see docs/application-access-lists.md. */
class AccessListAdminController extends Controller
{
    public function __construct(
        private readonly ApplicationAccessLists $lists,
        private readonly AccessListAdministration $administration,
    ) {}

    /** Every registered application, and whether its list decides access. */
    public function applications(): JsonResponse
    {
        return response()->json([
            'applications' => RegisteredApplication::query()->orderBy('name')->orderBy('key')->get()
                ->map(fn (RegisteredApplication $application): array => [
                    'key' => $application->key,
                    'name' => $application->name,
                    'access_list_active' => $application->hasActiveAccessList(),
                    'entry_count' => $this->lists->entries($application)->count(),
                ])->values(),
        ]);
    }

    public function index(RegisteredApplication $application): JsonResponse
    {
        return response()->json($this->payload($application));
    }

    public function update(Request $request, RegisteredApplication $application): JsonResponse
    {
        $input = $request->validate([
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

    /** Why one person can, or cannot, sign in to the application. */
    public function effective(RegisteredApplication $application, User $user): JsonResponse
    {
        abort_unless($application->hasActiveAccessList(), 404);
        $explanation = $this->lists->explain($user, $application);

        return response()->json([
            'subject' => (string) $user->getKey(),
            'allowed' => $explanation['allowed'],
            'deciding' => $explanation['deciding']->map(fn (ApplicationAccessEntry $entry): array => $this->entry($entry))->values(),
            'matching' => $explanation['matching']->map(fn (ApplicationAccessEntry $entry): array => $this->entry($entry))->values(),
            'test_login' => $user->isTestLogin(),
            'admission' => $this->admission($application, $user),
        ]);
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
                'access_list_active' => $fresh->hasActiveAccessList(),
                'access_list_enabled_at' => $fresh->access_list_enabled_at?->toIso8601String(),
                'client_ids' => $this->lists->clientIds($fresh),
            ],
            'entries' => $this->lists->entries($fresh)->map(fn (ApplicationAccessEntry $entry): array => $this->entry($entry))->values(),
        ];
    }

    /** @return array<string, mixed> */
    private function entry(ApplicationAccessEntry $entry): array
    {
        $label = match ($entry->principal) {
            ApplicationAccessEntry::PRINCIPAL_EVERYONE => 'Everyone',
            ApplicationAccessEntry::PRINCIPAL_ALL_USERS => 'All users',
            ApplicationAccessEntry::PRINCIPAL_ADMINISTRATORS => 'Administrators',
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
