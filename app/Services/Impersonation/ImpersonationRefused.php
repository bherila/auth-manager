<?php

namespace BWH\AuthManager\Services\Impersonation;

use RuntimeException;

/**
 * An impersonation the provider will not start, launch or continue. `$refusal` is one of
 * {@see Impersonations::REFUSALS}: stable, safe to show to the administrator and to the
 * application, and recorded in the audit log.
 */
final class ImpersonationRefused extends RuntimeException
{
    public function __construct(public readonly string $refusal)
    {
        parent::__construct(Impersonations::REFUSALS[$refusal] ?? 'The impersonation was refused.');
    }
}
