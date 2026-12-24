<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Console\Commands\Concerns\KeepsRowsRecoveryNeeds;
use BWH\AuthManager\Services\OffboxAuditExport;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Console\Command;

/**
 * Strips the personal details from audit events past the anonymization age and keeps the events
 * (docs/audit-log.md). With the off-box copy configured, only from events it already holds: the
 * copy records hashes of the address and the session id, which it could not make afterwards.
 */
final class AnonymizeAuditLog extends Command
{
    use KeepsRowsRecoveryNeeds;

    protected $signature = 'auth-manager:anonymize-audit-log';

    protected $description = 'Strip personal details from audit-log rows older than BHERILA_AUTH_AUDIT_ANONYMIZE_AFTER_DAYS that the off-box copy holds';

    public function handle(OffboxAuditExport $export, RecoveryHighWater $highWater): int
    {
        if (config('bherila-auth.audit.anonymize_after_days') === null) {
            $this->info('No anonymization age is set; every audit row keeps its details.');

            return self::SUCCESS;
        }
        $days = AuthAuditLog::anonymizeAfterDays();
        if ($days === null) {
            $this->warn('BHERILA_AUTH_AUDIT_ANONYMIZE_AFTER_DAYS is not a whole number of days from 1 through 36500; nothing was anonymized.');

            return self::SUCCESS;
        }

        $before = $this->firstRowTheCopyNeeds($export, $highWater, 'anonymized', 'No audit row was anonymized.');
        if ($before === false) {
            return self::FAILURE;
        }

        $changed = (new AuthAuditLog)->anonymizeAll($before);
        $this->info("Anonymized {$changed} audit rows older than {$days} days.");

        return self::SUCCESS;
    }
}
