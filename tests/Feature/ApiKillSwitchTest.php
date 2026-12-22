<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\OAuth\Api\ApiCatalogFragment;
use BWH\AuthManager\Models\ApiConsent;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\ApiPersonalToken;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\ApiAuthorization\AgentCredentials;
use BWH\AuthManager\Services\ApiAuthorization\ApiCatalog;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Testing\TestResponse;
use Tests\Concerns\IssuesAgentTokens;
use Tests\TestCase;

/** AUTH_MANAGER_APIS_DISABLED (docs/api-authorization.md, section 4, "Administration"). */
final class ApiKillSwitchTest extends TestCase
{
    use IssuesAgentTokens { setUp as agentSetUp; }
    use RefreshDatabase;

    private const BILLING = 'https://billing.example.test/mcp';

    protected function setUp(): void
    {
        $this->agentSetUp();
        RegisteredApplication::create(['key' => 'billing', 'name' => 'Billing', 'launch_url' => self::BILLING, 'enabled' => true]);
        $this->switchOff(null);
        $this->introspectionCredentials(['records', 'billing']);
    }

    private function catalog(): array
    {
        $records = $this->connectionApi('records', self::RESOURCE);
        $records['resources']['mcp']['scopes'][] = 'records:write';
        $records['resources']['rest'] = ['identifier' => 'https://app.example.test/api', 'scopes' => ['records:read']];
        $records['scopes'] += ['records:read' => ['description' => 'Read records'], 'records:write' => ['description' => 'Change records']];
        $records['policy']['personal_tokens'] = ['enabled' => true, 'resource' => 'rest', 'lifetimes' => ['P30D']];
        $records['fragment'] = ['sha256' => ApiCatalogFragment::digest($records)];

        return $this->agentCatalog(['records' => $records, 'billing' => $this->connectionApi('billing', self::BILLING)]);
    }

    /** Rebuild the configuration with this value, as a deployment does. */
    private function switchOff(mixed $value): void
    {
        config(['auth-manager.api_catalog' => ApiCatalog::switchOff($this->catalog(), $value)]);
    }

    private function createToken(): TestResponse
    {
        return $this->browser()->post('/settings/api-tokens', [
            'name' => 'Nightly export', 'api' => 'records', 'scopes' => ['records:read'], 'lifetime' => 'P30D',
        ]);
    }

    private function unavailable(TestResponse $response): void
    {
        $response->assertStatus(503)->assertHeader('Retry-After', '60');
    }

    public function test_a_connection_is_refused_while_its_api_is_off_and_resumes_with_the_same_tokens(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        $code = $this->code();
        $grants = ApiGrant::orderBy('id')->get()->toArray();
        $consents = ApiConsent::all()->toArray();

        $this->switchOff('records');
        $this->unavailable($this->renew($tokens));
        $this->unavailable($this->renew($tokens));
        $this->unavailable($this->exchange($code));
        $this->unavailable($this->introspect($tokens['access_token']));
        $this->browser()->get($this->authorize())->assertBadRequest()->assertExactJson(['error' => 'invalid_target']);
        $this->assertSame($grants, ApiGrant::orderBy('id')->get()->toArray());
        $this->assertSame($consents, ApiConsent::all()->toArray());

        $this->switchOff(null);
        $this->introspect($tokens['access_token'])->assertOk()->assertJsonPath('active', true);
        $this->renew($tokens)->assertOk();
        $this->exchange($code)->assertOk();
        // The consent still covers the request, so nobody is asked again.
        $this->browser()->get($this->authorize())->assertStatus(303);
    }

    public function test_only_the_named_api_goes_off_and_it_leaves_discovery(): void
    {
        $scopes = fn (): array => $this->getJson('/.well-known/oauth-authorization-server')->assertOk()->json('scopes_supported');
        $this->assertContains('records:write', $scopes());

        $this->switchOff('records');
        $this->assertSame(['mcp:use'], $scopes());
        $this->postJson('/oauth/agents/register', [
            'client_name' => 'My agent', 'redirect_uris' => [self::CALLBACK], 'scope' => 'mcp:use records:write',
        ])->assertBadRequest();
        $this->getJson('/.well-known/api-catalog/records')->assertNotFound();
        $this->getJson('/.well-known/api-catalog/billing')->assertOk();
        $billing = ['resource' => self::BILLING];
        $tokens = $this->exchange($this->code($billing), $billing)->assertOk()->json();
        $this->introspect($tokens['access_token'], 'billing')->assertJsonPath('active', true);
        $this->renew($tokens)->assertOk();

        $this->switchOff(null);
        $this->assertContains('records:write', $scopes());
        $this->getJson('/.well-known/api-catalog/records')->assertOk();
    }

    public function test_an_approval_in_flight_is_kept_for_when_the_api_returns(): void
    {
        $nonce = $this->browser()->get($this->authorize())->assertOk()->viewData('nonce');
        $this->switchOff('records');
        $this->unavailable($this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'approve']));
        $this->assertDatabaseCount('api_grants', 0);
        $this->assertDatabaseCount('api_consents', 0);

        $this->switchOff(null);
        $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'approve'])->assertStatus(303);
        $this->assertDatabaseCount('api_grants', 1);
    }

    public function test_personal_tokens_are_not_created_or_accepted_until_the_api_returns(): void
    {
        preg_match('/data-token>(amp_[A-Za-z0-9]{48})</', $this->createToken()->assertCreated()->getContent(), $match);

        $this->switchOff('records');
        $this->unavailable($this->introspect($match[1]));
        $this->browser()->get('/settings/api-tokens')->assertOk()
            ->assertSee('Nightly export')->assertSee('No API you can use offers personal tokens.');
        $this->createToken()->assertStatus(422);
        $this->assertSame(1, ApiPersonalToken::count());

        $this->switchOff(null);
        $this->introspect($match[1])->assertOk()->assertJsonPath('active', true);
        $this->createToken()->assertCreated();
    }

    public function test_a_replay_ends_its_lineage_even_while_the_api_is_off(): void
    {
        $first = $this->exchange($this->code())->assertOk()->json();
        $rotated = $this->renew($first)->assertOk()->json();
        $other = $this->exchange($this->code())->assertOk()->json();

        $this->switchOff('records');
        $this->renew($first)->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
        $this->assertSame('refresh_token', AuthAuditLog::where('event', AgentCredentials::REUSE_EVENT)->sole()->reason);

        $this->switchOff(null);
        $this->renew($rotated)->assertBadRequest();
        $this->renew($other)->assertOk();
    }

    public function test_the_value_is_a_list_and_a_bad_entry_switches_nothing_else_off(): void
    {
        $catalog = $this->catalog();
        $off = static fn (mixed $value): array => ApiCatalog::switchOff($catalog, $value);
        foreach ([null, '', ' , '] as $empty) {
            $this->assertSame([...$catalog, 'switched_off' => []], $off($empty));
        }
        $both = $off(' records , billing,records,');
        $this->assertSame(['records', 'billing'], $both['switched_off']);
        $this->assertSame([], $both['errors']);
        $this->assertFalse($both['apis']['records']['enabled'] || $both['apis']['billing']['enabled']);

        // Configuration turns the word `true` into a boolean.
        foreach (['Records', 'records;billing', 'records billing', '*', true] as $malformed) {
            $this->assertSame($catalog['apis'], $off($malformed)['apis']);
            $this->assertSame(['AUTH_MANAGER_APIS_DISABLED must list API keys separated by commas.'], $off($malformed)['errors']);
        }
        $mixed = $off('Records,retired,billing');
        $this->assertSame(['billing'], $mixed['switched_off']);
        $this->assertTrue($mixed['apis']['records']['enabled']);
        $this->assertCount(2, $mixed['errors']);

        // The resource profile's single API is not in a catalog, so this cannot switch it off.
        $legacy = ApiCatalog::load(self::ISSUER, null, null, self::RESOURCE);
        $this->assertNotEmpty(ApiCatalog::switchOff($legacy, 'legacy')['errors']);
        $this->assertSame($legacy['apis'], ApiCatalog::switchOff($legacy, 'legacy')['apis']);
    }

    public function test_the_release_check_names_what_is_off_and_fails_on_a_key_the_catalog_lacks(): void
    {
        $this->switchOff('records');
        $this->assertSame(0, Artisan::call('auth-manager:apis:check'));
        $this->assertStringContainsString('records: switched off by AUTH_MANAGER_APIS_DISABLED', Artisan::output());

        $this->switchOff('retired');
        $this->assertSame(1, Artisan::call('auth-manager:apis:check'));
        $this->assertStringContainsString('retired: listed in AUTH_MANAGER_APIS_DISABLED, but the catalog has no valid entry for it', Artisan::output());
        $this->getJson('/.well-known/api-catalog/records')->assertOk();
    }

    public function test_the_setting_reaches_the_configuration_and_a_bad_value_does_not_stop_it_loading(): void
    {
        $source = json_encode(['catalog_version' => 1, 'source' => ['kind' => 'operator'], 'apis' => [
            'records' => $this->connectionApi('records', self::RESOURCE), 'billing' => $this->connectionApi('billing', self::BILLING),
        ]]);
        $set = ['AUTH_MANAGER_API_CATALOG_JSON' => $source, 'AUTH_MANAGER_APIS_DISABLED' => 'records,Not a key'];
        // env() reads $_SERVER first, where a .env copied from the example already holds an empty value.
        [$server, $environment] = [$_SERVER, $_ENV];
        try {
            $_SERVER = [...$_SERVER, ...$set];
            $_ENV = [...$_ENV, ...$set];
            $catalog = (require config_path('auth-manager.php'))['api_catalog'];
        } finally {
            [$_SERVER, $_ENV] = [$server, $environment];
        }
        $this->assertFalse($catalog['apis']['records']['enabled']);
        $this->assertTrue($catalog['apis']['billing']['enabled']);
        $this->assertCount(1, $catalog['errors']);
    }
}
