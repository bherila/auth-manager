<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Services\OffboxAuditExport;
use BWH\AuthManager\Services\OffboxAuditExportRefused;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Console\Command;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Deletes audit events past the retention period (docs/audit-log.md), except the ones recovery
 * depends on: the newest, whose id RecoveryHighWater compares, and, with the off-box copy
 * configured, the last exported one and everything after it.
 */
final class PruneAuditLog extends Command
{
    private const BATCH = 1000;

    protected $signature = 'auth-manager:prune-audit-log';

    protected $description = 'Delete audit-log rows older than BHERILA_AUTH_AUDIT_RETENTION_DAYS that recovery no longer needs';

    public function handle(OffboxAuditExport $export, RecoveryHighWater $highWater): int
    {
        if (config('bherila-auth.audit.retention_days') === null) {
            $this->info('No retention period is set; every audit row is kept.');

            return self::SUCCESS;
        }
        $days = AuthAuditLog::retentionDays();
        if ($days === null) {
            $this->warn('BHERILA_AUTH_AUDIT_RETENTION_DAYS is not a whole number of days from 1 through 36500; nothing was deleted.');

            return self::SUCCESS;
        }

        // A restore the operator has not acknowledged yet: the rows are evidence until they have.
        if (! $highWater->current()) {
            Log::error('The audit log was not pruned: the recovery high-water guard does not trust this database.');
            $this->error('The database looks rolled back, or the high-water record cannot be checked (docs/recovery.md). No audit row was deleted.');

            return self::FAILURE;
        }

        $keepFrom = (int) $this->auditRows()->max('id');
        if ($export->configuredDisk() !== null) {
            try {
                $keepFrom = min($keepFrom, $export->exportedThrough());
            } catch (OffboxAuditExportRefused $refused) {
                Log::error('The audit log was not pruned: the off-box export refuses to run.', ['reason' => $refused->getMessage()]);
                $this->error($refused->getMessage().' No audit row was deleted.');

                return self::FAILURE;
            } catch (Throwable $failure) {
                // Storage exceptions can carry credentials. Never print them.
                Log::error('The audit log was not pruned: the off-box export could not be read.', ['exception' => $failure::class]);
                $this->error('The off-box audit export could not be read ('.$failure::class.'). No audit row was deleted.');

                return self::FAILURE;
            }
        }

        $cutoff = now()->subDays($days);
        $deleted = 0;
        do {
            $ids = $this->auditRows()->where('id', '<', $keepFrom)->where('created_at', '<', $cutoff)
                ->orderBy('id')->limit(self::BATCH)->pluck('id');
            $deleted += $this->auditRows()->whereIn('id', $ids)->delete();
        } while ($ids->count() === self::BATCH);

        $this->info("Deleted {$deleted} audit rows older than {$days} days.");

        return self::SUCCESS;
    }

    private function auditRows(): Builder
    {
        return DB::table((string) config('bherila-auth.audit.table', 'auth_audit_log'));
    }
}
