<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\AuthManager\Services\ApiAuthorization\ApiSigningKeys;
use Illuminate\Console\Command;

final class GenerateApiKey extends Command
{
    protected $signature = 'auth-manager:apis:keys:generate';

    protected $description = 'Generate a provider API signing key';

    public function handle(ApiSigningKeys $keys): void
    {
        $this->info($keys->generate());
    }
}
