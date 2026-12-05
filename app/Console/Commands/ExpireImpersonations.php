<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\AuthManager\Services\Impersonation\Impersonations;
use Illuminate\Console\Command;

/**
 * Record every provider-issued impersonation past its deadline as expired (docs/impersonation.md).
 *
 * The deadline is enforced whenever an impersonation is used, whether or not this runs; this
 * makes sure each one also gets its `impersonation_expired` audit event and has its token
 * revoked, in bounded batches, on the provider's schedule.
 */
class ExpireImpersonations extends Command
{
    protected $signature = 'auth-manager:impersonations-expire {--limit=500 : The most to expire in one run}';

    protected $description = 'Record provider-issued impersonations past their deadline as expired';

    public function handle(Impersonations $impersonations): int
    {
        $limit = max(1, min(5000, (int) $this->option('limit')));
        $expired = $impersonations->expireDue($limit);
        $this->components->info("Expired {$expired} impersonation".($expired === 1 ? '' : 's').'.');

        return self::SUCCESS;
    }
}
