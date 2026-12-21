<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\ApiAuthorization\ApiCatalog;
use Illuminate\Console\Command;

final class CheckApiCatalog extends Command
{
    protected $signature = 'auth-manager:apis:check';

    protected $description = 'Check the configured API catalog, registry ownership and alias dates';

    public function handle(): int
    {
        $catalog = config('auth-manager.api_catalog');
        $application = new RegisteredApplication;
        $schema = $application->getConnection()->getSchemaBuilder();
        $registered = $schema->hasTable($application->getTable())
            ? $application->newQuery()->pluck('key')->all() : null;
        $errors = ApiCatalog::releaseErrors($catalog, $registered, now('UTC')->toDateString());
        $credentials = config('auth-manager.api_introspection.credentials');
        $errors = [...$errors, ...$credentials['errors']];
        foreach ($credentials['clients'] as $client) {
            if (! isset($catalog['apis'][$client['api']])) {
                $errors[] = $client['api'].': introspection credential for an API the catalog does not define';
            }
        }
        foreach ($errors as $error) {
            $this->error($error);
        }
        if ($errors) {
            return self::FAILURE;
        }
        $this->info(count($catalog['apis']).' APIs configured.');

        return self::SUCCESS;
    }
}
