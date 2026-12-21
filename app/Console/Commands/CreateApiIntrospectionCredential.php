<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\AuthManager\Services\ApiAuthorization\ApiIntrospectionCredentials;
use Illuminate\Console\Command;

final class CreateApiIntrospectionCredential extends Command
{
    protected $signature = 'auth-manager:apis:introspection-credential {api : The catalog key of the API}';

    protected $description = 'Create an introspection credential for one API; nothing is stored';

    public function handle(): int
    {
        $api = (string) $this->argument('api');
        if (! isset(config('auth-manager.api_catalog.apis')[$api])) {
            $this->error('The API catalog has no API with that key.');

            return self::FAILURE;
        }
        $credential = ApiIntrospectionCredentials::generate($api);
        $this->line('Add this entry to AUTH_MANAGER_API_INTROSPECTION_CREDENTIALS on the provider:');
        $this->line(json_encode($credential['entry'], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        $this->line('Give the application this client ID and secret. The secret is not shown again:');
        $this->line('client_id='.$credential['client_id']);
        $this->line('client_secret='.$credential['secret']);

        return self::SUCCESS;
    }
}
