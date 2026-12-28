<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Middleware\AuthenticateReconciliationClient;
use BWH\AuthManager\Models\IdentityMerge;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Services\IdentityMergeFeed;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;

/** Merged accounts, for the applications that hold records under the old subject (docs/identity-merges.md). */
final class IdentityMergeFeedController extends Controller
{
    public function __construct(private readonly IdentityMergeFeed $feed) {}

    public function index(Request $request): JsonResponse
    {
        $data = $request->validate(['limit' => ['sometimes', 'integer', 'min:1', 'max:100'], 'after' => ['sometimes', 'uuid']]);
        $client = $this->client($request);
        $after = isset($data['after']) ? $this->feed->position($client, $data['after']) : 0;
        if ($after === null) {
            throw ValidationException::withMessages(['after' => ['The merge is not assigned to this application.']]);
        }
        $page = $this->feed->pendingFor($client, (int) ($data['limit'] ?? 100), $after);

        return response()->json([
            'contract_version' => 1,
            'data' => $page['items']->map(static fn (IdentityMerge $merge): array => [
                'id' => $merge->public_id,
                'subject' => $merge->subject,
                'into_subject' => $merge->into_subject,
                'merged_at' => $merge->merged_at->toISOString(),
            ])->all(),
            'has_more' => $page['has_more'],
        ]);
    }

    public function acknowledge(Request $request, string $merge): JsonResponse
    {
        return response()->json(['contract_version' => 1, 'acknowledgement' => [
            'merge_id' => $merge,
            'acknowledged_at' => $this->feed->acknowledge($this->client($request), $merge)->acknowledged_at?->toISOString(),
        ]]);
    }

    private function client(Request $request): PassportClient
    {
        $client = $request->attributes->get(AuthenticateReconciliationClient::CLIENT_ATTRIBUTE);
        abort_unless($client instanceof PassportClient, 401);

        return $client;
    }
}
