<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Console\Commands\Concerns\KeepsRowsRecoveryNeeds;
use BWH\AuthManager\Services\OffboxAuditExport;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Console\Command;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;

/**
 * Deletes audit events past the retention period (docs/audit-log.md), except the ones recovery
 * depends on: the newest, whose id RecoveryHighWater compares, and, with the off-box copy
 * configured, the last exported one and everything after it.
 */
final class PruneAuditLog extends Command
{
    use KeepsRowsRecoveryNeeds;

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

        $neededFrom = $this->firstRowTheCopyNeeds($export, $highWater, 'pruned', 'No audit row was deleted.');
        if ($neededFrom === false) {
            return self::FAILURE;
        }
        $newest = (int) $this->auditRows()->max('id');
        $keepFrom = $neededFrom === null ? $newest : min($newest, $neededFrom);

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
