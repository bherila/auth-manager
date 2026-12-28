<?php

namespace BWH\AuthManager\Services;

use BWH\AuthManager\Models\IdentityMerge;
use BWH\AuthManager\Models\IdentityMergeClient;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\User;
use Illuminate\Support\Collection;

/** What applications are told about merged accounts, and what they have confirmed (docs/identity-merges.md). */
final class IdentityMergeFeed
{
    /**
     * Merges this application has not confirmed, oldest first.
     *
     * @return array{items: Collection<int, IdentityMerge>, has_more: bool}
     */
    public function pendingFor(PassportClient $client, int $limit, int $after = 0): array
    {
        $rows = IdentityMergeClient::query()->with('merge')
            ->where('oauth_client_id', (string) $client->getKey())->whereNull('acknowledged_at')
            ->where('identity_merge_id', '>', $after)->orderBy('identity_merge_id')->limit($limit + 1)->get();

        return [
            'items' => $rows->take($limit)->map(static fn (IdentityMergeClient $row): IdentityMerge => $row->merge)->values(),
            'has_more' => $rows->count() > $limit,
        ];
    }

    /** The row id a page continues after: the last merge the client was sent, or null if it is not theirs. */
    public function position(PassportClient $client, string $publicId): ?int
    {
        $merge = IdentityMerge::query()->where('public_id', $publicId)
            ->whereHas('clients', static fn ($clients) => $clients->where('oauth_client_id', (string) $client->getKey()))->first();

        return $merge === null ? null : (int) $merge->getKey();
    }

    /** The application's records are under the kept subject. Repeating it keeps the first time. */
    public function acknowledge(PassportClient $client, string $publicId): IdentityMergeClient
    {
        $row = IdentityMergeClient::query()->where('oauth_client_id', (string) $client->getKey())
            ->whereHas('merge', static fn ($merge) => $merge->where('public_id', $publicId))->firstOrFail();
        IdentityMergeClient::query()->whereKey($row->getKey())->whereNull('acknowledged_at')->update(['acknowledged_at' => now()]);

        return $row->refresh();
    }

    /** @return list<string> subjects of every account merged into this one */
    public function formerSubjects(User $user): array
    {
        return array_values(IdentityMerge::query()->where('into_user_id', $user->getKey())->orderBy('id')->pluck('subject')
            ->map(static fn (mixed $subject): string => (string) $subject)->all());
    }
}
