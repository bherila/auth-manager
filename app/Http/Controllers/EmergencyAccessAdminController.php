<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\EmergencyAccessDesignation;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\EmergencyAccess;
use BWH\AuthManager\Services\Federation\EmergencyAccessGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * The emergency-access administrator designation (docs/federation.md, "Emergency access"). Available
 * whether or not federation is enabled: it replaces the documented procedure for keeping a local
 * administrator. Changes need recent authentication and are audited.
 */
final class EmergencyAccessAdminController extends Controller
{
    public function __construct(private readonly EmergencyAccess $emergencyAccess, private readonly EmergencyAccessGuard $guard) {}

    public function index(): JsonResponse
    {
        $designations = EmergencyAccessDesignation::query()->with('user')->orderBy('designated_at')->orderBy('id')->get();
        $people = $designations->map(static fn (EmergencyAccessDesignation $designation): ?User => $designation->user)->filter()->values();
        $local = $this->guard->localAdministrators($people)->map(static fn (User $user): int => (int) $user->getKey())->all();

        return response()->json([
            'designations' => $designations->filter(static fn (EmergencyAccessDesignation $designation): bool => $designation->user instanceof User)
                ->map(static fn (EmergencyAccessDesignation $designation): array => [
                    'user' => [
                        'id' => (int) $designation->user_id,
                        'subject' => $designation->user->providerSubject(),
                        'name' => (string) $designation->user->name,
                        'email' => (string) $designation->user->email,
                    ],
                    'designated_at' => $designation->designated_at->toISOString(),
                    'can_sign_in_locally' => in_array((int) $designation->user_id, $local, true),
                ])->values(),
            'required_rule_exists' => $this->guard->requiredRuleExists(),
        ])->header('Cache-Control', 'private, no-store');
    }

    public function update(Request $request, User $user): JsonResponse
    {
        /** @var User $actor */
        $actor = $request->user();
        $this->emergencyAccess->designate($request, $actor, $user);

        return response()->json(['emergency_access' => true]);
    }

    public function destroy(Request $request, User $user): JsonResponse
    {
        /** @var User $actor */
        $actor = $request->user();
        $this->emergencyAccess->remove($request, $actor, $user);

        return response()->json(['emergency_access' => false]);
    }
}
