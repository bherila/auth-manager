<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;

/**
 * A provider administrator's binding of an upstream identity to an account, and unlinking it
 * (docs/federation.md, "Linked identities"). Binding answers 404 while federation is off;
 * unlinking only takes a sign-in method away and is always available. Both need recent
 * authentication and are audited.
 */
final class LinkedIdentityAdminController extends Controller
{
    public function __construct(private readonly LinkedIdentities $links) {}

    public function index(User $user): JsonResponse
    {
        return response()->json(['linked_identities' => $this->links->payloads([(int) $user->getKey()])[(int) $user->getKey()]])
            ->header('Cache-Control', 'private, no-store');
    }

    public function store(Request $request, User $user): JsonResponse
    {
        $input = $request->validate([
            'provider' => ['required', 'string', 'max:64'],
            // Bounded before anything else reads it; the provider's type decides the exact form.
            'upstream_subject' => ['required', 'string', 'max:'.LinkedIdentity::MAX_SUBJECT_BYTES],
        ]);
        $provider = IdentityProvider::query()->where('key', $input['provider'])->first();
        if (! $provider instanceof IdentityProvider || $provider->key !== $input['provider']) {
            throw ValidationException::withMessages(['provider' => __('No identity provider has this key.')]);
        }
        /** @var User $actor */
        $actor = $request->user();
        $link = $this->links->bind($request, $actor, $user, $provider, $input['upstream_subject']);

        return response()->json(['linked_identity' => LinkedIdentities::payload($link)], 201);
    }

    public function destroy(Request $request, User $user, LinkedIdentity $linkedIdentity): JsonResponse
    {
        /** @var User $actor */
        $actor = $request->user();
        $this->links->unlink($request, $actor, $user, $linkedIdentity);

        return response()->json(['linked_identities' => $this->links->payloads([(int) $user->getKey()])[(int) $user->getKey()]]);
    }
}
