<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\OAuth\Session\RememberedProviderLogins;
use BWH\AuthManager\Models\IdentityMerge;
use BWH\AuthManager\Models\IdentityTombstone;
use BWH\AuthManager\Models\IdentityTombstoneClient;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use BWH\AuthManager\Support\ReconciliationClientRegistry;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use LogicException;

/** Shared retirement writes; callers own authorization, ordered locks and auditing. */
final class IdentityRetirement
{
    public function __construct(
        private readonly ProviderAdministrators $administrators,
        private readonly ReconciliationClientRegistry $clients,
    ) {}

    /** Call inside a transaction with the target held under the directory lock. */
    public function retire(User $locked): IdentityTombstone
    {
        if (DB::transactionLevel() < 1) {
            throw new LogicException('Identity retirement requires a locked directory transaction.');
        }
        // Accounts merged into this one are the same person: applications that still hold records
        // under those subjects must delete them too (docs/identity-merges.md).
        foreach (User::query()->where('merged_into_id', $locked->getKey())->orderBy('id')->lockForUpdate()->get() as $former) {
            $this->retire($former);
        }
        IdentityMerge::query()->where('user_id', $locked->getKey())->delete();
        $now = now();
        $tombstone = IdentityTombstone::query()->create([
            'public_id' => (string) Str::uuid(),
            'subject' => (int) $locked->getKey(),
            'provider_subject' => $locked->providerSubject(),
            'tombstoned_at' => $now,
            'purge_after' => $now->copy()->addDays(max(1, (int) config('identity-deletion.retention_days', 30))),
        ]);
        foreach ($this->clients->all() as $client) {
            IdentityTombstoneClient::query()->create([
                'identity_tombstone_id' => $tombstone->getKey(),
                'oauth_client_id' => (string) $client->getKey(),
                'oauth_client_name' => (string) $client->name,
            ]);
        }
        // Its upstream identities resolve to nothing from now on, and stay claimed so they are
        // never linked to anyone else without an explicit new binding (docs/federation.md).
        app(LinkedIdentities::class)->retireForAccount($locked);
        $locked->disabled_at ??= $now;
        $this->administrators->invalidateAuthority($locked);
        app(RememberedProviderLogins::class)->forgetUser((string) $locked->getAuthIdentifier());
        // Delivery records of mail about the account go with it (docs/mail-delivery.md); those
        // about invitations to its address go with the invitations at purge.
        OutboundMailMessage::query()->where('user_id', $locked->getKey())->delete();
        $locked->delete();

        return $tombstone->load('clients');
    }
}
