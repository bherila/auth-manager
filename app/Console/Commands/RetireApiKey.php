<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\AuthManager\Services\ApiAuthorization\ApiSigningKeys;
use Illuminate\Console\Command;

final class RetireApiKey extends Command
{
    protected $signature = 'auth-manager:apis:keys:retire {kid}';

    protected $description = 'Retire a provider API signing key';

    public function handle(ApiSigningKeys $keys): void
    {
        $keys->retire($this->argument('kid'));
    }
}
