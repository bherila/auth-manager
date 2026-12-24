<?php

namespace Tests\Feature;

use BWH\Auth\OAuth\Api\ApiCatalogFragment;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\ApiAuthorization\ApiCatalog;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Artisan;
use Tests\TestCase;

final class ApiCatalogTest extends TestCase
{
    use RefreshDatabase;

    private const ISSUER = 'https://identity.example.test';

    private function api(string $key = 'records'): array
    {
        $url = "https://{$key}.example.test";

        $api = [
            'application' => $key, 'name' => ucfirst($key), 'enabled' => true,
            'default_resource' => 'mcp',
            'resources' => ['mcp' => ['identifier' => $url.'/api/mcp', 'scopes' => ['mcp:use'], 'requires' => ['mcp:use']]],
            'scopes' => ['mcp:use' => ['description' => 'Connect a client', 'connection' => true]],
            'policy' => ['user_access' => 'granted', 'dynamic_registration' => true, 'first_party_consent_skip' => false],
        ];

        return [...$api, 'fragment' => ['sha256' => ApiCatalogFragment::digest($api), 'generated_from' => 'private-build']];
    }

    private function load(array $apis, array $source = ['kind' => 'operator'], string $issuer = self::ISSUER): array
    {
        return ApiCatalog::load($issuer, null, json_encode(['catalog_version' => 1, 'source' => $source, 'apis' => $apis]));
    }

    public function test_catalog_is_per_api_and_only_reviewed_public_fields_are_published(): void
    {
        $catalog = $this->load(['records' => $this->api(), 'books' => $this->api('books'), 'off' => [...$this->api('off'), 'enabled' => false]]);
        $this->assertSame([], $catalog['errors']);
        $this->assertSame(300, $catalog['apis']['records']['lifetimes']['access']);
        config(['auth-manager.api_catalog' => $catalog]);
        $this->getJson('/.well-known/api-catalog/records')->assertOk()
            ->assertJsonPath('resources.mcp.identifier', 'https://records.example.test/api/mcp')
            ->assertJsonMissingPath('policy')->assertJsonMissingPath('fragment.generated_from');
        $this->getJson('/.well-known/api-catalog/off')->assertNotFound();
        $this->getJson('/.well-known/api-catalog/missing')->assertNotFound();
        $this->getJson('/.well-known/oauth-authorization-server')->assertNotFound();
    }

    public function test_collision_disables_all_claimants_but_leaves_unrelated_apis_available(): void
    {
        $other = $this->api('books');
        $other['resources']['mcp']['identifier'] = 'https://RECORDS.example.test:443/api/mcp';
        $catalog = $this->load(['records' => $this->api(), 'books' => $other, 'third' => $this->api('third')]);
        $this->assertSame(['third'], array_keys($catalog['apis']));
        $this->assertCount(2, $catalog['errors']);
    }

    public function test_a_bad_entry_cannot_expand_its_scope_or_disable_a_peer(): void
    {
        foreach ([
            'application' => 'foreign',
            'name' => '<script>',
            'resources.mcp.identifier' => self::ISSUER.'/oauth',
            'resources.mcp.scopes' => ['absent'],
            'resources.mcp.requires' => [],
            'scopes.identity:read' => ['description' => 'Sign in'],
            'policy.access_token_ttl' => 'PT16M',
            'policy.refresh_absolute' => 'P366D',
            'policy.personal_tokens' => ['enabled' => true, 'resource' => 'mcp', 'lifetimes' => ['P30D']],
            'policy.user_access' => 'unknown',
            'policy.dynamic_registration' => 'yes',
            'fragment.sha256' => 'wrong',
        ] as $field => $value) {
            $api = $this->api();
            data_set($api, $field, $value);
            $catalog = $this->load(['records' => $api, 'books' => $this->api('books')],
                ['kind' => 'application', 'deployed_with' => ['books', 'records']]);
            $this->assertSame(['books'], array_keys($catalog['apis']), $field);
            $this->assertCount(1, $catalog['errors']);
        }
    }

    public function test_invalid_sources_fail_closed_without_echoing_input_or_throwing_at_boot(): void
    {
        foreach (['private-build', '{"apis":{}}', 'null', '[]', str_repeat('a', 1048577)] as $invalid) {
            $catalog = ApiCatalog::load(self::ISSUER, null, $invalid);
            $this->assertSame([], $catalog['apis']);
            $this->assertNotEmpty($catalog['errors']);
            $this->assertStringNotContainsString('private-build', implode(' ', $catalog['errors']));
        }
        $this->assertSame([], ApiCatalog::load(self::ISSUER, null, null)['errors']);
        $this->assertNotEmpty(ApiCatalog::load(self::ISSUER, 'relative.json', null)['errors']);
    }

    public function test_the_catalog_the_release_carries_applies_unless_the_server_names_one(): void
    {
        $file = dirname(__DIR__, 2).'/bootstrap/api-catalog.json';
        $named = tempnam(sys_get_temp_dir(), 'catalog');
        $this->assertFileDoesNotExist($file);
        $names = ['AUTH_MANAGER_API_CATALOG' => true, 'AUTH_MANAGER_API_CATALOG_JSON' => true];
        [$env, $server] = [array_intersect_key($_ENV, $names), array_intersect_key($_SERVER, $names)];
        $process = array_filter(array_map(getenv(...), array_combine(array_keys($names), array_keys($names))), is_string(...));
        $clear = function () use ($names): void {
            [$_ENV, $_SERVER] = [array_diff_key($_ENV, $names), array_diff_key($_SERVER, $names)];
            array_map(putenv(...), array_keys($names));
        };
        $clear();
        $catalog = fn (): array => (require dirname(__DIR__, 2).'/config/auth-manager.php')['api_catalog'];
        $write = fn (string $to, string $key): string => tap((string) json_encode(['catalog_version' => 1,
            'source' => ['kind' => 'operator'], 'apis' => [$key => $this->api($key)]]), fn (string $json) => file_put_contents($to, $json));

        try {
            $this->assertArrayNotHasKey('sha256', $catalog());
            $carried = $write($file, 'records');
            $this->assertSame(['records'], array_keys($catalog()['apis']));
            $this->assertSame([], $catalog()['errors']);
            $this->assertSame(hash('sha256', $carried), $catalog()['sha256']);
            // The release engine refuses a release whose own file is not the one in use.
            $this->assertSame(realpath($file), realpath($catalog()['file']));

            $_ENV['AUTH_MANAGER_API_CATALOG'] = $_SERVER['AUTH_MANAGER_API_CATALOG'] = $named;
            $other = $write($named, 'books');
            $this->assertSame(['books'], array_keys($catalog()['apis']));
            $this->assertSame([hash('sha256', $other), $named], [$catalog()['sha256'], $catalog()['file']]);
            $clear();

            // Two catalogs are one too many: neither applies.
            $_ENV['AUTH_MANAGER_API_CATALOG_JSON'] = $_SERVER['AUTH_MANAGER_API_CATALOG_JSON'] = $other;
            $this->assertSame([], $catalog()['apis']);
            $this->assertNotEmpty($catalog()['errors']);
            $this->assertArrayNotHasKey('sha256', $catalog());
            $clear();

            // Unreadable content still has a digest, so the check that follows can give the reason.
            file_put_contents($file, '{');
            $this->assertNotEmpty($catalog()['errors']);
            $this->assertSame(hash('sha256', '{'), $catalog()['sha256']);
        } finally {
            $clear();
            [$_ENV, $_SERVER] = [[...$_ENV, ...$env], [...$_SERVER, ...$server]];
            foreach ($process as $name => $value) {
                putenv("{$name}={$value}");
            }
            @unlink($file);
            unlink($named);
        }
    }

    public function test_an_unconfigured_resource_instance_remains_on_legacy_credentials(): void
    {
        $resource = 'https://records.example.test/mcp';
        $catalog = ApiCatalog::load(self::ISSUER, null, null, $resource);
        $this->assertTrue($catalog['apis']['legacy']['legacy']);
        $this->assertSame($resource, $catalog['apis']['legacy']['resources']['default']['identifier']);
        $this->assertSame([], ApiCatalog::releaseErrors($catalog, [], '2027-01-01'));
        config(['auth-manager.api_catalog' => $catalog]);
        $this->getJson('/.well-known/api-catalog/legacy')->assertNotFound();
    }

    public function test_embedded_issuer_allows_host_resources_outside_its_mount(): void
    {
        $issuer = 'https://records.example.test/auth';
        $this->assertSame([], $this->load(['records' => $this->api()], issuer: $issuer)['errors']);
        $api = $this->api();
        $api['resources']['mcp']['identifier'] = $issuer.'/api';
        $this->assertNotEmpty($this->load(['records' => $api], issuer: $issuer)['errors']);
    }

    public function test_release_checks_registry_and_alias_expiry_without_a_time_dependent_boot(): void
    {
        $api = $this->api();
        $api['resources']['mcp_alias'] = ['identifier' => 'https://records.example.test/old', 'scopes_from' => 'mcp', 'alias_until' => '2027-01-31'];
        $catalog = $this->load(['records' => $api]);
        $this->assertSame([], $catalog['errors']);
        config(['auth-manager.api_catalog' => $catalog]);
        $this->travelTo(now()->parse('2027-01-01'));
        $this->artisan('auth-manager:apis:check')->assertFailed();
        RegisteredApplication::create(['key' => 'records', 'name' => 'Records', 'launch_url' => 'https://records.example.test/login', 'enabled' => true]);
        $this->artisan('auth-manager:apis:check')->expectsOutputToContain('Catalog sha256: '.$catalog['sha256'])->assertSuccessful();
        $this->travelTo(now()->parse('2027-02-01'));
        $this->artisan('auth-manager:apis:check')->assertFailed();
        $this->getJson('/.well-known/api-catalog/records')->assertOk();
    }

    public function test_the_release_check_finds_an_entry_that_is_not_the_generated_fragment(): void
    {
        config([
            'bherila-auth.oauth_server.resources' => [
                'rest' => ['uri' => 'https://records.example.test/api', 'scopes' => ['records:write', 'records:read']],
                'mcp' => ['uri' => 'https://records.example.test/mcp', 'scopes' => ['records:read', 'mcp:use']],
            ],
            'bherila-auth.oauth_server.scopes' => ['mcp:use' => 'Connect a client', 'records:read' => 'Read récords', 'records:write' => 'Change records'],
            'bherila-auth.provider_api.sensitive_scopes' => 'records:write',
            'bherila-auth.provider_api.catalog' => ['api' => 'records', 'name' => 'Records', 'default_resource' => 'rest'],
        ]);
        $fragment = ApiCatalogFragment::generate('records@example');
        RegisteredApplication::create(['key' => 'records', 'name' => 'Records', 'launch_url' => 'https://records.example.test/login', 'enabled' => true]);
        $entry = [
            'application' => 'records', 'enabled' => true,
            ...array_intersect_key($fragment, array_flip(['name', 'default_resource', 'resources', 'scopes'])),
            'policy' => ['user_access' => 'granted', 'dynamic_registration' => true, 'first_party_consent_skip' => false],
            'fragment' => ['sha256' => $fragment['sha256'], 'generated_from' => $fragment['generated_from']],
        ];
        $check = function (array $changes) use ($entry): int {
            foreach ($changes as $field => $value) {
                data_set($entry, $field, $value);
            }
            $catalog = $this->load(['records' => $entry]);
            $this->assertSame([], $catalog['errors']);
            config(['auth-manager.api_catalog' => $catalog]);

            return Artisan::call('auth-manager:apis:check');
        };

        // The generated entry passes, with whatever the instance decides for itself.
        $this->assertSame(0, $check([]));
        $this->assertSame(0, $check(['enabled' => false, 'policy.user_access' => 'open', 'policy.access_token_ttl' => 'PT10M',
            'resources.alias' => ['identifier' => 'https://records.example.test/old', 'scopes_from' => 'mcp', 'alias_until' => '2999-01-31']]));

        foreach ([
            'name' => 'Other', 'default_resource' => 'mcp',
            'resources.rest.identifier' => 'https://records.example.test/other', 'resources.rest.scopes' => ['records:read'],
            'resources.rest.requires' => ['records:read'], 'resources.more' => ['identifier' => 'https://records.example.test/more', 'scopes' => ['records:read']],
            'scopes.records:read.description' => 'Read everything', 'scopes.records:write.sensitive' => false,
            'fragment.sha256' => str_repeat('a', 64),
        ] as $field => $value) {
            $this->assertSame(1, $check([$field => $value]), $field);
            $this->assertStringContainsString('records: its name, resources or scopes do not match the fragment digest', Artisan::output(), $field);
        }
    }
}
