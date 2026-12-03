<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Middleware\AuthenticateReconciliationClient;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Models\ApplicationInviteCodeRedemption;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * An application reads who redeemed its invite codes (docs/application-access-lists.md, "Invite
 * codes"): its own codes only, each person by provider subject, with the code's payload. This is
 * how it learns what someone redeemed at the provider, signed in or by accepting the invitation a
 * code sent them. Read with the same client and operation as admissions.
 */
final class ApplicationCodeRedemptionsController extends Controller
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
        $query = ApplicationInviteCodeRedemption::query()
            ->whereIn('application_invite_code_id', ApplicationInviteCode::query()->select('id')->where('registered_application_id', $application->getKey()))
            ->where('id', '>', (int) ($input['after'] ?? 0))
            ->orderBy('id');
        if (isset($input['subject'])) {
            $person = User::query()->where('subject', $input['subject'])
                ->orWhere(fn ($where) => $where->whereNull('subject')->whereKey(ctype_digit($input['subject']) ? (int) $input['subject'] : 0))
                ->first();
            $query->where('user_id', $person?->getKey() ?? 0);
        }
        $redemptions = $query->limit($limit + 1)->get();
        $more = $redemptions->count() > $limit;
        $redemptions = $redemptions->take($limit)->values();

        $subjects = User::query()->whereKey($redemptions->pluck('user_id')->unique()->values()->all())->get()
            ->mapWithKeys(static fn (User $user): array => [(int) $user->getKey() => $user->providerSubject()]);
        $codes = ApplicationInviteCode::query()->whereKey($redemptions->pluck('application_invite_code_id')->unique()->values()->all())->get()->keyBy('id');

        return response()->json([
            'contract_version' => self::CONTRACT_VERSION,
            'application' => $application->key,
            'redemptions' => $redemptions
                ->filter(static fn (ApplicationInviteCodeRedemption $redemption): bool => isset($subjects[$redemption->user_id]))
                ->map(static fn (ApplicationInviteCodeRedemption $redemption): array => [
                    'id' => $redemption->id,
                    'subject' => $subjects[$redemption->user_id],
                    'code_id' => $redemption->application_invite_code_id,
                    'redeemed_at' => $redemption->redeemed_at->toIso8601String(),
                    'payload' => $codes[$redemption->application_invite_code_id]?->payload,
                ])->values(),
            'next_after' => $more ? $redemptions->last()?->id : null,
        ], 200, ['Cache-Control' => 'no-store']);
    }
}
