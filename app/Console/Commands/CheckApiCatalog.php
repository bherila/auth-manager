<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\Auth\OAuth\Api\ApiCatalogFragment;
use BWH\Auth\OAuth\DelegatedAccess\DelegatedAccessException;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\ApiAuthorization\ApiCatalog;
use BWH\AuthManager\Services\ApiAuthorization\ApplicationEligibility;
use BWH\AuthManager\Services\DelegatedAccess\DelegatedAccessTransport;
use Illuminate\Console\Command;

final class CheckApiCatalog extends Command
{
    protected $signature = 'auth-manager:apis:check';

    protected $description = 'Check the configured API catalog, registry ownership and alias dates';

    public function handle(DelegatedAccessTransport $transport): int
    {
        $catalog = config('auth-manager.api_catalog');
        $application = new RegisteredApplication;
        $schema = $application->getConnection()->getSchemaBuilder();
        $registered = $schema->hasTable($application->getTable())
            ? $application->newQuery()->pluck('key')->all() : null;
        $errors = ApiCatalog::releaseErrors($catalog, $registered, now('UTC')->toDateString());
        $errors = [...$errors, ...$this->fragmentErrors($catalog['apis'])];
        $credentials = config('auth-manager.api_introspection.credentials');
        $errors = [...$errors, ...$credentials['errors']];
        foreach ($credentials['clients'] as $client) {
            if (! isset($catalog['apis'][$client['api']])) {
                $errors[] = $client['api'].': introspection credential for an API the catalog does not define';
            }
        }
        $errors = [...$errors, ...$this->eligibilityErrors($catalog['apis'], $transport)];
        foreach ($errors as $error) {
            $this->error($error);
        }
        foreach ($catalog['switched_off'] ?? [] as $key) {
            $this->warn($key.': switched off by AUTH_MANAGER_APIS_DISABLED');
        }
        if ($errors) {
            return self::FAILURE;
        }
        $this->info(count($catalog['apis']).' APIs configured.'.(isset($catalog['sha256']) ? ' Catalog sha256: '.$catalog['sha256'] : ''));

        return self::SUCCESS;
    }

    /**
     * Entries whose name, resources or scopes are not those their application generated.
     *
     * The digest covers only the fragment's fields. The instance adds the rest (application, switch,
     * policy and aliases), and a generated fragment never holds an alias.
     *
     * @param  array<string, array<string, mixed>>  $apis
     * @return list<string>
     */
    private function fragmentErrors(array $apis): array
    {
        $errors = [];
        foreach ($apis as $key => $api) {
            if ($api['legacy'] ?? false) {
                continue;
            }
            $api['resources'] = array_filter($api['resources'], static fn (array $resource): bool => ! isset($resource['scopes_from']));
            if (! hash_equals($api['fragment']['sha256'], ApiCatalogFragment::digest($api))) {
                $errors[] = $key.': its name, resources or scopes do not match the fragment digest; copy the generated fragment again';
            }
        }

        return $errors;
    }

    /**
     * What would stop an application that decides for itself from being asked. At run time each of
     * these is "no usable answer": the API issues nothing.
     *
     * @param  array<string, array<string, mixed>>  $apis
     * @return list<string>
     */
    private function eligibilityErrors(array $apis, DelegatedAccessTransport $transport): array
    {
        $apis = array_filter($apis, static fn (array $api): bool => $api['enabled'] && ! ($api['legacy'] ?? false)
            && ApplicationEligibility::decides($api));
        $errors = [];
        foreach ($apis as $key => $api) {
            try {
                $transport->eligibilityRoute($api['application']);
            } catch (DelegatedAccessException $missing) {
                $errors[] = $key.': '.match ($missing->outcome) {
                    'integration_disabled' => 'its application decides who may use it, but delegated access is off',
                    'eligibility_not_offered' => "its application's delegated access entry does not add eligibility",
                    'own_key_required' => 'its application has no delegated access signing key of its own',
                    default => 'the delegated access configuration is malformed; run auth-manager:delegated-access:check',
                };
            }
        }
        $store = config('auth-manager.api_eligibility.cache_store');
        if ($apis && $store !== null) {
            if (in_array(config("cache.stores.{$store}.driver"), [null, 'database', 'file'], true)) {
                $errors[] = 'AUTH_MANAGER_API_CACHE_STORE must name a configured store, not one kept in the database or files.';
            } elseif ($store === (config('cache.limiter') ?? config('cache.default'))) {
                $errors[] = 'AUTH_MANAGER_API_CACHE_STORE must not be the rate limiter store, whose limits hold while the cache is down.';
            }
        }

        return $errors;
    }
}
