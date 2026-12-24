<?php

namespace BWH\AuthManager\Console\Commands\Concerns;

use BWH\AuthManager\Services\OffboxAuditExport;
use BWH\AuthManager\Services\OffboxAuditExportRefused;
use BWH\AuthManager\Services\RecoveryHighWater;
use Illuminate\Support\Facades\Log;
use Throwable;

/** For a command that deletes or changes old audit rows (docs/audit-log.md, "Retention"). */
trait KeepsRowsRecoveryNeeds
{
    /**
     * The first row the off-box copy still needs as it is, null when there is no copy, or false
     * after reporting why no row may be touched.
     *
     * @param  string  $done  what the command does to a row: "pruned"
     * @param  string  $untouched  the sentence that ends every refusal: "No audit row was deleted."
     */
    private function firstRowTheCopyNeeds(OffboxAuditExport $export, RecoveryHighWater $highWater, string $done, string $untouched): int|false|null
    {
        // A restore the operator has not acknowledged yet: the rows are evidence until they have.
        if (! $highWater->current()) {
            Log::error("The audit log was not {$done}: the recovery high-water guard does not trust this database.");
            $this->error("The database looks rolled back, or the high-water record cannot be checked (docs/recovery.md). {$untouched}");

            return false;
        }
        if ($export->configuredDisk() === null) {
            return null;
        }

        try {
            return $export->exportedThrough();
        } catch (OffboxAuditExportRefused $refused) {
            Log::error("The audit log was not {$done}: the off-box export refuses to run.", ['reason' => $refused->getMessage()]);
            $this->error($refused->getMessage().' '.$untouched);
        } catch (Throwable $failure) {
            // Storage exceptions can carry credentials. Never print them.
            Log::error("The audit log was not {$done}: the off-box export could not be read.", ['exception' => $failure::class]);
            $this->error('The off-box audit export could not be read ('.$failure::class.'). '.$untouched);
        }

        return false;
    }
}
