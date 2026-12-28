<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\IdentityMerge;
use BWH\AuthManager\Models\IdentityMergeClient;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\IdentityMerges;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/** Merging two accounts of one person, for provider administrators (docs/identity-merges.md). */
final class IdentityMergeAdminController extends Controller
{
    public function __construct(private readonly IdentityMerges $merges, private readonly ProviderAdministrators $administrators) {}

    /** Accounts merged into this one, and which applications have moved their records. */
    public function index(User $user): JsonResponse
    {
        $merges = IdentityMerge::query()->with('clients')->where('into_user_id', $user->getKey())->orderBy('id')->get();
        $people = User::query()->whereKey($merges->pluck('user_id')->all())->get()->keyBy('id');
        $mailbox = User::mailboxKey((string) $user->email);
        $duplicates = $mailbox === null ? [] : User::query()->where('mailbox_key', $mailbox)->whereNull('merged_into_id')
            ->whereKeyNot($user->getKey())->orderBy('id')->limit(10)->get()->map(self::person(...))->all();

        return response()->json([
            'merges' => $merges->map(static fn (IdentityMerge $merge): array => [
                'id' => $merge->public_id,
                'email' => $people->get($merge->user_id)?->email,
                'merged_at' => $merge->merged_at->toISOString(),
                'applications' => $merge->clients->sortBy('oauth_client_name')->map(static fn (IdentityMergeClient $client): array => [
                    'name' => $client->oauth_client_name, 'confirmed_at' => $client->acknowledged_at?->toISOString(),
                ])->values()->all(),
            ])->all(),
            'possible_duplicates' => $duplicates,
        ]);
    }

    /** Find the account to merge by its exact address, and say what merging it would do. */
    public function preview(Request $request, User $user): JsonResponse
    {
        $data = $request->validate(['email' => ['required', 'string', 'email', 'max:255']]);
        $other = User::firstHoldingEmail(User::query()->whereNull('merged_into_id'), $data['email']);
        if (! $other instanceof User) {
            return response()->json(['message' => __('No account has that address.')], 404);
        }

        return response()->json([
            'account' => self::person($other) + ['revision' => $this->administrators->revision($other)],
            ...$this->merges->preview($user, $other, $this->actor($request)),
        ]);
    }

    public function store(Request $request, User $user): JsonResponse
    {
        $data = $request->validate([
            'merge_user_id' => ['required', 'integer'],
            'expected_revision' => ['required', 'string', 'size:64'],
            'merge_revision' => ['required', 'string', 'size:64'],
        ]);
        $merge = $this->merges->merge($request, $this->actor($request), $user, User::query()->findOrFail($data['merge_user_id']),
            $data['expected_revision'], $data['merge_revision']);

        return response()->json(['merge' => ['id' => $merge->public_id, 'expected_application_count' => $merge->clients->count()]], 201);
    }

    /** @return array{id: int, name: string, email: string} */
    private static function person(User $user): array
    {
        return ['id' => (int) $user->getKey(), 'name' => (string) $user->name, 'email' => (string) $user->email];
    }

    private function actor(Request $request): User
    {
        $actor = $request->user();
        abort_unless($actor instanceof User, 401);

        return $actor;
    }
}
