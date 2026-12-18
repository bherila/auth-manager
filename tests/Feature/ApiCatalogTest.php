<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\ApiAuthorization\ApiCatalog;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

final class ApiCatalogTest extends TestCase
{
    use RefreshDatabase;

    private const ISSUER = 'https://identity.example.test';

    private function api(string $key = 'records'): array
    {
        $url = "https://{$key}.example.test";

        return [
            'application' => $key, 'name' => ucfirst($key), 'enabled' => true,
            'default_resource' => 'mcp',
            'resources' => ['mcp' => ['identifier' => $url.'/api/mcp', 'scopes' => ['mcp:use'], 'requires' => ['mcp:use']]],
            'scopes' => ['mcp:use' => ['description' => 'Connect a client', 'connection' => true]],
            'policy' => ['user_access' => 'granted', 'dynamic_registration' => true, 'first_party_consent_skip' => false],
            'fragment' => ['sha256' => str_repeat('a', 64), 'generated_from' => 'private-build'],
        ];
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
        $this->artisan('auth-manager:apis:check')->assertSuccessful();
        $this->travelTo(now()->parse('2027-02-01'));
        $this->artisan('auth-manager:apis:check')->assertFailed();
        $this->getJson('/.well-known/api-catalog/records')->assertOk();
    }
}
