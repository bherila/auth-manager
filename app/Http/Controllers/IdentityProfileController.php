<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Middleware\AuthenticateReconciliationClient;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Services\ProfileRefreshCredentials;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * One person's current name and email for a relying application between sign-ins
 * (docs/identity-profile-refresh.md).
 *
 * The client credential alone discloses nothing, and neither does a caller-chosen subject: the
 * request must also carry the profile refresh credential that person's own sign-in gave this
 * client, still bound to that subject, that sign-in's generation and an unrevoked token.
 */
final class IdentityProfileController extends Controller
{
    public function __construct(
        private readonly RecoveryHighWater $recovery,
        private readonly ProfileRefreshCredentials $credentials,
    ) {}

    public function __invoke(Request $request): JsonResponse
    {
        $client = $request->attributes->get(AuthenticateReconciliationClient::CLIENT_ATTRIBUTE);
        if (! $client instanceof PassportClient || ! $this->credentials->eligible($client)) {
            return response()->json(['message' => 'Valid relying-application credentials are required.'], 401)
                ->header('Cache-Control', 'private, no-store');
        }

        $data = $request->validate([
            'subject' => ['required', 'string', 'max:255'],
            'profile_refresh_token' => ['required', 'string', 'max:'.ProfileRefreshCredentials::MAX_LENGTH],
        ]);
        // As for identity status: never answer from a database a restore rolled back (docs/recovery.md).
        if (! $this->recovery->current()) {
            return response()->json(['message' => 'Identity profile is temporarily unavailable. Try again later.'], 503)
                ->header('Retry-After', '60')
                ->header('Cache-Control', 'private, no-store');
        }
        $epoch = $this->recovery->epoch();

        $user = $this->credentials->verify($client, $data['subject'], $data['profile_refresh_token']);
        // One answer for every refusal: an unknown, disabled, deleted or ungranted subject, a
        // credential for someone else, a revoked, expired or reset one, or a malformed one.
        if ($user === null) {
            return response()->json(['contract_version' => 1, 'available' => false, 'recovery_epoch' => $epoch]);
        }

        return response()->json([
            'contract_version' => 1,
            'available' => true,
            'subject' => $user->providerSubject(),
            // The sign-in's generation, which verify() established is still the account's.
            'credential_version' => (int) $user->credential_version,
            'recovery_epoch' => $epoch,
            'name' => $user->name,
            'email' => $user->email,
            // As in the sign-in identity: present only as true, while the address is proven.
            ...($user->email_verified_at !== null ? ['email_verified' => true] : []),
        ]);
    }
}
