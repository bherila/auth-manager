<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\AuthManager\Services\ApiAuthorization\ApiSigningKeys;
use Illuminate\Console\Command;

final class ActivateApiKey extends Command
{
    protected $signature = 'auth-manager:apis:keys:activate {kid} {--emergency : Immediately remove the old key and activate the replacement}';

    protected $description = 'Activate a provider API signing key';

    public function handle(ApiSigningKeys $keys): void
    {
        $keys->activate($this->argument('kid'), (bool) $this->option('emergency'));
    }
}
