<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\MinimumSignIn;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;

/** The weakest sign-in an application accepts (docs/minimum-sign-in.md). */
final class ApplicationMinimumSignInController extends Controller
{
    public function __construct(private readonly MinimumSignIn $minimum) {}

    public function show(RegisteredApplication $application): JsonResponse
    {
        return $this->answer($application);
    }

    public function update(Request $request, RegisteredApplication $application): JsonResponse
    {
        $input = $request->validate([
            'level' => ['present', 'nullable', 'string', Rule::in(array_keys(MinimumSignIn::LEVELS))],
            'existing' => ['sometimes', 'string', Rule::in(['keep', 'stop'])],
        ]);
        /** @var User $actor */
        $actor = $request->user();

        return $this->answer($this->minimum->set($request, $actor, $application, $input['level'], ($input['existing'] ?? 'keep') === 'stop'));
    }

    private function answer(RegisteredApplication $application): JsonResponse
    {
        return response()->json([
            'level' => $application->minimum_sign_in,
            // Existing connections below this level end at their next refresh.
            'level_on_refresh' => $application->minimum_sign_in_on_refresh,
            // By level: how many existing connections are below it and would otherwise keep working.
            'affected' => array_map(fn (string $level): int => $this->minimum->affected($application, $level), array_combine(array_keys(MinimumSignIn::LEVELS), array_keys(MinimumSignIn::LEVELS))),
            'ending' => $this->minimum->ending($application),
            'personal_tokens' => $this->minimum->personalTokens($application),
            'without_passkey' => $this->minimum->withoutPasskey($application),
            'code_after_password' => (bool) config('auth-manager.sign_in.code_after_password'),
            'organization_sign_in' => (bool) config('auth-manager.federation.enabled')
                && SignInRule::query()->where('enabled', true)->where('mode', SignInRule::MODE_REQUIRED)->exists(),
        ])->header('Cache-Control', 'private, no-store');
    }
}
