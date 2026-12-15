<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\DirectoryCopy\PrivateArchiveFile;
use BWH\AuthManager\Services\Federation\FederationAudit;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use InvalidArgumentException;
use Throwable;

/** Run in maintenance mode after a restore, before any new sign-ins (docs/recovery.md). */
final class RecoverFederation extends Command
{
    protected $signature = 'auth-manager:federation-recover
        {file : Private JSONL of successful unlinks from the pre-restore audit export}
        {--previous-epoch= : Epoch of the export}
        {--apply : Retire restored links and invalidate all restored refresh windows}';

    protected $description = 'Check or reapply audited unlinks after raising the recovery epoch';

    public function handle(RecoveryHighWater $recovery, ProviderAdministrators $administrators): int
    {
        $epoch = $this->option('previous-epoch');
        if (! is_string($epoch) || ! ctype_digit($epoch) || (int) $epoch < 1 || (int) $epoch !== $recovery->epoch() - 1 || ! $recovery->current()) {
            $this->error('Specify --previous-epoch and raise the recovery epoch before reconciling federation.');

            return self::FAILURE;
        }
        $apply = (bool) $this->option('apply');
        try {
            $bytes = PrivateArchiveFile::read((string) $this->argument('file'));
            $count = DB::transaction(function () use ($bytes, $administrators, $apply, $epoch): int {
                $users = $administrators->lockDirectory()->keyBy('id');
                $matches = [];
                foreach (explode("\n", $bytes) as $line) {
                    if (trim($line) === '') {
                        continue;
                    }
                    $event = json_decode($line, true, 32);
                    $data = $event['metadata'] ?? null;
                    if (($event['event'] ?? null) !== FederationAudit::EVENT_IDENTITY_UNLINKED || ($event['succeeded'] ?? null) !== true
                        || ! is_int($event['id'] ?? null) || ! is_int($event['user_id'] ?? null)
                        || ! is_int($data['linked_identity_id'] ?? null) || ! is_int($data['identity_provider_id'] ?? null)
                        || ! is_string($data['issuer'] ?? null) || ! is_string($data['upstream_subject_sha256'] ?? null)) {
                        throw new InvalidArgumentException('Expected only successful unlink rows with complete account and link evidence.');
                    }
                    $link = LinkedIdentity::query()->lockForUpdate()->find($data['linked_identity_id']);
                    if (! $link || $link->retired_at !== null) {
                        continue;
                    }
                    $user = $users->get($event['user_id']);
                    if (! $user instanceof User || $link->user_id !== $event['user_id']
                        || $link->identity_provider_id !== $data['identity_provider_id'] || $link->issuer !== $data['issuer']
                        || ! hash_equals(FederationAudit::subjectHash($link->upstream_subject), $data['upstream_subject_sha256'])
                        || ($event['email_sha256'] ?? null) !== hash('sha256', mb_strtolower(trim($user->email)))) {
                        throw new InvalidArgumentException('Restored link or account differs from the unlink record. Reconcile it manually before proceeding.');
                    }
                    $matches[$link->getKey()] = [$link, $user, $event['id']];
                }

                if ($apply) {
                    // Restored upstream authentication is history. Neither kind of renewal survives.
                    LinkedIdentity::query()->whereNull('retired_at')
                        ->where(static fn ($query) => $query->whereNotNull('window_renewed_at')->orWhereNotNull('outage_verified_at'))
                        ->update(['window_renewed_at' => null, 'outage_verified_at' => null]);
                    foreach ($matches as [$link, $user, $auditId]) {
                        $link->forceFill([
                            'former_user_id' => $user->getKey(), 'user_id' => null,
                            'retired_at' => now(), 'retired_reason' => LinkedIdentity::RETIRED_UNLINKED,
                        ])->save();
                        $administrators->invalidateAuthority($user);
                        AuthAuditLog::create([
                            'user_id' => $user->getKey(), 'email' => $user->email,
                            'event' => FederationAudit::EVENT_IDENTITY_UNLINKED, 'auth_method' => 'console', 'succeeded' => true,
                            'metadata' => [
                                'linked_identity_id' => $link->getKey(), 'identity_provider_id' => $link->identity_provider_id,
                                'issuer' => $link->issuer, 'upstream_subject_sha256' => FederationAudit::subjectHash($link->upstream_subject),
                                'previous_epoch' => (int) $epoch, 'replayed_audit_id' => $auditId,
                            ],
                        ]);
                    }
                }

                return count($matches);
            });
        } catch (Throwable $failure) {
            $this->error($failure instanceof InvalidArgumentException ? $failure->getMessage() : 'Federation recovery failed. Check the database and retry.');

            return self::FAILURE;
        }

        if ($apply && ! $recovery->current()) {
            $this->error('Recovery applied but the high-water guard is unavailable. Keep maintenance mode on.');

            return self::FAILURE;
        }
        $this->info($apply
            ? "Retired {$count} restored links and cleared restored refresh windows."
            : "Would retire {$count} restored links and clear restored refresh windows. Run again with --apply.");

        return self::SUCCESS;
    }
}
