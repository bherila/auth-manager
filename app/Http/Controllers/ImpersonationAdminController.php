<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\ProviderImpersonation;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Impersonation\ImpersonationRefused;
use BWH\AuthManager\Services\Impersonation\Impersonations;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * "View as…" on a person's directory page (docs/impersonation.md).
 *
 * Reached only by an active provider administrator (the route group's RequireProviderAdmin), who
 * also needs `impersonate:<application>` to start one. Any provider administrator may revoke a
 * running one: ending it only takes access away.
 */
final class ImpersonationAdminController extends Controller
{
    public function __construct(private readonly Impersonations $impersonations) {}

    public function index(Request $request, User $user): JsonResponse
    {
        /** @var User $actor */
        $actor = $request->user();

        return response()->json([
            'enabled' => $this->impersonations->applications() !== [],
            'options' => $this->impersonations->options($request, $actor, $user),
            'running' => array_map(static fn (ProviderImpersonation $impersonation): array => [
                'id' => $impersonation->public_id,
                'application' => $impersonation->application,
                'actor' => $impersonation->actor === null ? null : [
                    'subject' => $impersonation->actor->providerSubject(),
                    'name' => (string) $impersonation->actor->name,
                ],
                'reason' => $impersonation->reason,
                'started_at' => $impersonation->created_at?->toISOString(),
                'expires_at' => $impersonation->expiresAtIso(),
                'launched' => $impersonation->launched_at !== null,
            ], $this->impersonations->runningFor($user)),
        ])->header('Cache-Control', 'private, no-store');
    }

    public function store(Request $request, User $user): JsonResponse
    {
        $input = $request->validate([
            'application' => ['required', 'string', 'max:64'],
            'reason' => ['required', 'string', 'min:'.Impersonations::REASON_MIN, 'max:'.Impersonations::REASON_MAX],
        ]);
        $reason = trim($input['reason']);
        if (mb_strlen($reason) < Impersonations::REASON_MIN) {
            return response()->json(['message' => 'Give a reason of at least '.Impersonations::REASON_MIN.' characters.',
                'errors' => ['reason' => ['Give a reason of at least '.Impersonations::REASON_MIN.' characters.']]], 422);
        }

        /** @var User $actor */
        $actor = $request->user();
        try {
            $launch = $this->impersonations->start($request, $actor, $user, $input['application'], $reason);
        } catch (ImpersonationRefused $refused) {
            // A missing passkey sign-in is the shared "sign in again" refusal, so the page offers it.
            if ($refused->refusal === 'recent_authentication_required') {
                return response()->json(['message' => $refused->getMessage(), 'error' => FreshSignIn::REQUIRED,
                    'purpose' => FreshSignIn::VIEW_AS, 'refusal' => $refused->refusal], 403)
                    ->header('Cache-Control', 'private, no-store');
            }

            return response()->json(['message' => $refused->getMessage(), 'error' => $refused->refusal], 403)
                ->header('Cache-Control', 'private, no-store');
        }

        return response()->json(['redirect' => $launch], 201)->header('Cache-Control', 'private, no-store');
    }

    public function destroy(Request $request, User $user, string $impersonation): JsonResponse
    {
        $running = ProviderImpersonation::query()->where('public_id', $impersonation)->where('target_id', $user->getKey())->first();
        abort_unless($running instanceof ProviderImpersonation && hash_equals($running->public_id, $impersonation), 404);
        /** @var User $administrator */
        $administrator = $request->user();
        abort_unless($this->impersonations->revoke($request, $administrator, $running), 409, 'This view-as session has already ended.');

        return response()->json(['revoked' => true]);
    }
}
