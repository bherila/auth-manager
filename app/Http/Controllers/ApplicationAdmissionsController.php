<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Middleware\AuthenticateReconciliationClient;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationAdmission;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * An application reads how its people were admitted (docs/application-access-lists.md): its own
 * admissions only, identified by provider subject, so it can build an invite tree without
 * matching email addresses. Only an application whose access list is active has admissions.
 */
final class ApplicationAdmissionsController extends Controller
{
    public const CONTRACT_VERSION = 1;

    private const MAX_LIMIT = 500;

    public function __invoke(Request $request): JsonResponse
    {
        $client = $request->attributes->get(AuthenticateReconciliationClient::CLIENT_ATTRIBUTE);
        abort_unless($client instanceof PassportClient, 401);
        $application = RegisteredApplication::query()
            ->where('enabled', true)
            ->whereHas('clients', fn ($query) => $query->whereKey($client->getKey()))
            ->first();
        if (! $application instanceof RegisteredApplication || ! $application->hasActiveAccessList()) {
            return response()->json(['error' => 'application_has_no_access_list'], 404);
        }

        $input = $request->validate([
            'after' => ['nullable', 'integer', 'min:0'],
            'limit' => ['nullable', 'integer', 'min:1', 'max:'.self::MAX_LIMIT],
            'subject' => ['nullable', 'string', 'max:255'],
        ]);
        $limit = (int) ($input['limit'] ?? 200);
        $query = ApplicationAdmission::query()
            ->where('registered_application_id', $application->getKey())
            ->whereIn('subject', User::query()->select('id'))
            ->where('id', '>', (int) ($input['after'] ?? 0))
            ->orderBy('id');
        if (isset($input['subject'])) {
            $person = User::query()->where('subject', $input['subject'])
                ->orWhere(fn ($where) => $where->whereNull('subject')->whereKey(ctype_digit($input['subject']) ? (int) $input['subject'] : 0))
                ->first();
            $query->where('subject', $person?->getKey() ?? 0);
        }
        $admissions = $query->limit($limit + 1)->get();
        $more = $admissions->count() > $limit;
        $admissions = $admissions->take($limit)->values();

        $ids = $admissions->pluck('subject')->merge($admissions->pluck('invited_by'))->filter()->unique()->values()->all();
        $subjects = User::withTrashed()->whereKey($ids)->get()
            ->mapWithKeys(static fn (User $user): array => [(int) $user->getKey() => $user->providerSubject()]);
        // Only this application's own codes: a source_id is never looked up across applications.
        $codeIds = $admissions->where('source', ApplicationAccessEntry::SOURCE_CODE)->pluck('source_id')->filter(static fn (mixed $id): bool => ctype_digit((string) $id))->all();
        $payloads = ApplicationInviteCode::query()->where('registered_application_id', $application->getKey())->whereKey($codeIds)->get()
            ->mapWithKeys(static fn (ApplicationInviteCode $code): array => [(string) $code->getKey() => $code->payload]);

        return response()->json([
            'contract_version' => self::CONTRACT_VERSION,
            'application' => $application->key,
            'admissions' => $admissions->map(static fn (ApplicationAdmission $admission): array => [
                'id' => $admission->id,
                'subject' => $subjects[$admission->subject] ?? null,
                'source' => $admission->source,
                'invited_by' => $admission->invited_by === null ? null : ($subjects[$admission->invited_by] ?? null),
                'admitted_at' => $admission->admitted_at->toIso8601String(),
                // What the application stored on the invite code that admitted this person; null otherwise.
                'payload' => $admission->source === ApplicationAccessEntry::SOURCE_CODE ? ($payloads[(string) $admission->source_id] ?? null) : null,
            ])->values(),
            'next_after' => $more ? $admissions->last()?->id : null,
        ]);
    }
}
