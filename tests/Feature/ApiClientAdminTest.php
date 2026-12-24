<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Models\ApiConsent;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\ApiPersonalToken;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\ApiClients;
use BWH\AuthManager\Services\ApiAuthorization\ApiConsents;
use BWH\AuthManager\Services\ApiAuthorization\ClientFingerprint;
use BWH\AuthManager\Services\ApiAuthorization\PersonalTokens;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Exceptions\HttpResponseException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Concerns\IssuesAgentTokens;
use Tests\TestCase;

/** docs/agent-pilot.md, "Administration". */
final class ApiClientAdminTest extends TestCase
{
    use IssuesAgentTokens { setUp as agentSetUp; }
    use RefreshDatabase;

    private User $admin;

    protected function setUp(): void
    {
        $this->agentSetUp();
        $this->admin = User::factory()->create(['user_role' => 'admin']);
    }

    private function admin(bool $recent = true): static
    {
        $this->flushSession();

        return $this->actingAs($this->admin)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $this->admin->credential_version,
            ...($recent ? [ProviderAdministrators::CONFIRMATION_KEY => ['user_id' => (string) $this->admin->id,
                'credential_version' => (int) $this->admin->credential_version, 'authenticated_at' => now()->timestamp]] : []),
        ]);
    }

    /** @param  array<string, mixed>  $metadata */
    private function registration(array $metadata = []): TestResponse
    {
        // The registration throttle counts by address.
        return $this->withServerVariables(['REMOTE_ADDR' => '192.0.2.'.random_int(1, 254)])
            ->postJson('/oauth/agents/register', ['client_name' => 'My agent', 'redirect_uris' => [self::CALLBACK], ...$metadata]);
    }

    private function fingerprint(?string $client = null): string
    {
        return DB::table('api_agents')->where('id', $client ?? $this->client)->value('fingerprint');
    }

    private function token(User $user, string $name = 'Nightly export'): ApiPersonalToken
    {
        $token = new ApiPersonalToken;
        $token->forceFill(['user_id' => $user->id, 'name' => $name, 'api' => 'records', 'resource' => 'https://app.example.test/api',
            'scopes' => ['records:read'], 'token_hash' => hash('sha256', Str::random()), 'credential_version' => 0,
            'recovery_epoch' => 1, 'expires_at' => now()->addMonth()])->save();

        return $token;
    }

    public function test_registrations_that_describe_themselves_alike_share_a_fingerprint(): void
    {
        $native = ['redirect_uris' => ['http://127.0.0.1:3210/callback', 'http://[::1]/callback']];
        $first = $this->registration($native)->assertCreated()->json('client_id');
        $same = $this->registration(['client_name' => ' my  AGENT ', 'redirect_uris' => ['http://[::1]:9/callback', 'http://127.0.0.1:5555/callback']])->json('client_id');
        $this->assertSame($this->fingerprint($first), $this->fingerprint($same));
        $this->assertNotSame($first, $same);
        $this->assertNotSame($this->fingerprint(), $this->fingerprint($first));

        // A software_id replaces the name, and can never pass for one.
        $software = $this->registration(['software_id' => 'my agent'])->json('client_id');
        $renamed = $this->registration(['software_id' => 'my agent', 'client_name' => 'Renamed'])->json('client_id');
        $this->assertSame($this->fingerprint($software), $this->fingerprint($renamed));
        $this->assertNotSame($this->fingerprint(), $this->fingerprint($software));

        // One this instance cannot store counts as none; it never refuses the client.
        foreach ([['x'], 7, '', "a\u{202E}b", str_repeat('x', 256)] as $unusable) {
            $client = $this->registration(['software_id' => $unusable])->assertCreated()->json('client_id');
            $this->assertSame($this->fingerprint(), $this->fingerprint($client));
        }
        // Different redirect URIs, or a port on anything but loopback, are a different client.
        $this->assertNotSame(ClientFingerprint::of(null, 'A', ['https://a.example.test:8443/']), ClientFingerprint::of(null, 'A', ['https://a.example.test/']));
    }

    public function test_a_denied_fingerprint_cannot_register_and_malformed_entries_are_ignored(): void
    {
        config(['auth-manager.api_denied_clients' => 'nonsense, ,'.strtoupper($this->fingerprint()).',../../x,'.str_repeat('0', 63)]);
        $this->registration()->assertBadRequest()->assertJsonPath('error', 'invalid_client_metadata')->assertHeader('Cache-Control', 'no-store, private');
        $this->registration(['client_name' => 'Another agent'])->assertCreated();
        $this->assertDatabaseCount('api_agents', 2);

        // What is registered already keeps working until it is revoked.
        $tokens = $this->exchange($this->code())->assertOk()->json();
        $this->renew($tokens)->assertOk();

        $this->admin()->get('/admin/api-clients')->assertOk()->assertSee('Fingerprints denied now: 1.')
            ->assertSee('they are not fingerprints: 3.')->assertSee('>Denied<', false);
        foreach ([null, ['a'], 7, ','] as $value) {
            config(['auth-manager.api_denied_clients' => $value]);
            $this->registration()->assertCreated();
        }
    }

    public function test_the_page_groups_registrations_and_counts_them(): void
    {
        $this->exchange($this->code())->assertOk();
        $this->registration()->assertCreated();
        DB::table('api_agents')->where('id', $this->registration()->json('client_id'))->update(['created_at' => now()->subHours(30)]);
        $hostile = '<script>alert(1)</script>';
        $this->registration(['client_name' => $hostile])->assertCreated();

        $page = $this->admin()->get('/admin/api-clients')->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertSee('data-nav="api-clients" aria-current="page"', false)
            ->assertDontSee($hostile, false)->assertSee('<bdi>'.e($hostile).'</bdi>', false)
            ->assertSee($this->fingerprint());
        $groups = $page->viewData('groups')->items();
        $this->assertCount(2, $groups);
        $this->assertSame(['fingerprint' => $this->fingerprint(), 'name' => 'My agent', 'other_names' => 0,
            'bound' => 1, 'unbound' => 2, 'recent' => 2, 'people' => 1, 'denied' => false], $groups[0]);
        $this->assertSame(['bound' => 0, 'unbound' => 1, 'people' => 0], array_intersect_key($groups[1], array_flip(['bound', 'unbound', 'people'])));

        // Nor is one from before a restore: its next renewal ends it.
        $epoch = ApiGrant::sole()->recovery_epoch;
        ApiGrant::query()->update(['recovery_epoch' => $epoch + 1]);
        $this->assertSame(0, $this->get('/admin/api-clients')->viewData('groups')->items()[0]['people']);
        ApiGrant::query()->update(['recovery_epoch' => $epoch]);
        $this->assertSame(1, $this->get('/admin/api-clients')->viewData('groups')->items()[0]['people']);

        // A connection past its limit is no longer live, though its registration remains.
        ApiGrant::query()->update(['expires_at' => now()->subMinute()]);
        $this->assertSame(0, $this->get('/admin/api-clients')->viewData('groups')->items()[0]['people']);
    }

    public function test_the_page_is_paginated(): void
    {
        foreach (range(1, 26) as $i) {
            DB::table('api_agents')->insert(['id' => (string) Str::uuid(), 'name' => "Agent {$i}", 'redirect_uris' => '["https://client.example.test/"]',
                'fingerprint' => hash('sha256', (string) $i), 'created_at' => now(), 'updated_at' => now()]);
        }
        $first = $this->admin()->get('/admin/api-clients')->assertOk()->viewData('groups');
        $this->assertSame([25, 27], [count($first->items()), $first->total()]);
        $this->assertCount(2, $this->get('/admin/api-clients?page=2')->assertOk()->viewData('groups')->items());
    }

    public function test_registrations_from_an_earlier_release_are_fingerprinted_when_the_page_opens(): void
    {
        $fingerprint = $this->fingerprint();
        // The earlier release's insert names no new column.
        DB::table('api_agents')->insert(['id' => $old = (string) Str::uuid(), 'name' => 'My agent', 'redirect_uris' => json_encode([self::CALLBACK]),
            'created_at' => now(), 'updated_at' => $updated = now()->subDays(3)->startOfSecond()]);
        $this->assertNull(DB::table('api_agents')->where('id', $old)->value('fingerprint'));
        $this->admin()->get('/admin/api-clients')->assertOk();
        $row = DB::table('api_agents')->find($old);
        $this->assertSame($fingerprint, $row->fingerprint);
        // Its idle time is still measured from its last use.
        $this->assertSame($updated->toDateTimeString(), $row->updated_at);

        // Only so many per call, and revoking takes in any that are left.
        DB::table('api_agents')->update(['fingerprint' => null]);
        $this->assertTrue(app(ApiClients::class)->fingerprintOlder(1));
        $this->post("/admin/api-clients/{$fingerprint}/revoke", ['confirm' => '1'])->assertStatus(303);
        $this->assertDatabaseCount('api_agents', 0);
        $this->assertFalse(app(ApiClients::class)->fingerprintOlder());
    }

    public function test_the_migration_can_be_undone_with_registrations_present(): void
    {
        $migration = require base_path('database/migrations/2026_12_26_000000_add_fingerprint_to_api_agents.php');
        $migration->down();
        $this->assertFalse(Schema::hasColumn('api_agents', 'fingerprint'));
        $this->assertDatabaseHas('api_agents', ['id' => $this->client]);
        $migration->up();
        $this->assertTrue(Schema::hasIndex('api_agents', 'api_agents_fingerprint'));
        $this->admin()->get('/admin/api-clients')->assertOk()->assertSee('My agent');
    }

    public function test_revoking_a_fingerprint_ends_it_for_everyone_and_nothing_else(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        $first = [$this->client, $this->owner];
        $this->client = $this->registration()->json('client_id');
        $this->owner = User::factory()->create(['user_role' => 'user']);
        $others = $this->exchange($this->code())->assertOk()->json();
        $second = $this->client;
        $this->registration();
        $fingerprint = $this->fingerprint();
        // Another client the same person uses.
        $this->client = $this->registration(['client_name' => 'My agent', 'software_id' => 'other'])->json('client_id');
        $kept = $this->exchange($this->code())->assertOk()->json();
        $keptClient = $this->client;

        $this->admin()->get('/admin/api-clients/'.$fingerprint)->assertOk()->assertSee('the 3 registrations')
            ->assertSee($first[1]->email)->assertSee($this->owner->email);
        $this->post("/admin/api-clients/{$fingerprint}/revoke")->assertStatus(303)->assertSessionHasErrors('confirm');
        $this->assertDatabaseCount('api_agents', 4);

        $this->admin()->post("/admin/api-clients/{$fingerprint}/revoke", ['confirm' => '1'])->assertStatus(303)
            ->assertRedirect('/admin/api-clients')->assertSessionHas('status');
        foreach ([[$first[0], $tokens], [$second, $others]] as [$client, $ended]) {
            $this->renew($ended, ['client_id' => $client])->assertBadRequest();
        }
        $this->renew($kept, ['client_id' => $keptClient])->assertOk();
        $this->assertSame([$keptClient], DB::table('api_agents')->pluck('id')->all());
        $this->assertSame([$keptClient], ApiConsent::pluck('client_id')->all());
        $this->assertSame([$keptClient], ApiGrant::pluck('client_id')->all());

        $audit = AuthAuditLog::where('event', ApiClients::CLIENTS_REVOKED_EVENT)->sole();
        $this->assertSame((int) $this->admin->id, (int) $audit->acting_user_id);
        $this->assertNull($audit->user_id);
        $this->assertEquals(['fingerprint' => $fingerprint, 'client_name' => 'My agent', 'registrations' => 3,
            'connections' => 2, 'grants' => 2, 'people' => 2], $audit->metadata);

        // Nothing left to revoke: no second record, and the page is gone.
        $this->admin()->post("/admin/api-clients/{$fingerprint}/revoke", ['confirm' => '1'])->assertStatus(303);
        $this->assertSame(1, AuthAuditLog::where('event', ApiClients::CLIENTS_REVOKED_EVENT)->count());
        $this->get('/admin/api-clients/'.$fingerprint)->assertNotFound();
    }

    public function test_revoking_a_fingerprint_counts_connections_from_before_consent_records_once(): void
    {
        $this->exchange($this->code())->assertOk();
        $this->exchange($this->code())->assertOk();
        ApiConsent::query()->delete();
        ApiGrant::query()->update(['scopes' => null]);
        $this->client = $this->registration()->json('client_id');
        $this->exchange($this->code())->assertOk();

        $this->admin()->post('/admin/api-clients/'.$this->fingerprint().'/revoke', ['confirm' => '1'])->assertStatus(303);
        $counts = AuthAuditLog::where('event', ApiClients::CLIENTS_REVOKED_EVENT)->sole()->metadata;
        $this->assertSame([2, 3], [$counts['connections'], $counts['grants']]);
    }

    public function test_an_administrator_sees_and_revokes_one_connection_or_token(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        $token = $this->token($this->owner, '<b>Nightly</b>');
        $kept = $this->token($this->owner);
        $url = "/admin/users/{$this->owner->id}/api-access";
        $page = $this->admin()->get($url)->assertOk()->assertHeader('Cache-Control', 'no-store, private')
            ->assertSee('My agent')->assertSee('Records')->assertSee('mcp:use')->assertSee('Last used')
            ->assertSee('<bdi>'.e('<b>Nightly</b>').'</bdi>', false)->assertSee('records:read')->assertSee('Not used yet')
            ->assertSee('/admin/api-clients/'.$this->fingerprint());
        foreach ([$token->token_hash, ApiGrant::sole()->refresh_hash, $tokens['refresh_token']] as $secret) {
            $this->assertStringNotContainsString($secret, (string) $page->getContent());
        }
        $consent = ApiConsent::sole();

        // Only through the person they belong to.
        $someone = User::factory()->create(['user_role' => 'user']);
        $this->post("/admin/users/{$someone->id}/api-access/connections/{$consent->id}/revoke")->assertStatus(303);
        $this->post("/admin/users/{$someone->id}/api-access/tokens/{$token->id}/revoke")->assertStatus(303);
        $this->assertNull($consent->fresh()->revoked_at);
        $this->assertNotNull($token->fresh());

        $this->post("{$url}/tokens/{$token->id}/revoke")->assertStatus(303)->assertRedirect($url);
        $this->assertSame([$kept->id], ApiPersonalToken::pluck('id')->all());
        $this->post("{$url}/connections/{$consent->id}/revoke")->assertStatus(303)->assertRedirect($url);
        $this->renew($tokens)->assertBadRequest();
        $this->assertDatabaseMissing('api_agents', ['id' => $this->client]);

        foreach ([ApiConsents::REVOKED_EVENT, PersonalTokens::REVOKED_EVENT] as $event) {
            $audit = AuthAuditLog::where('event', $event)->sole();
            $this->assertSame([(int) $this->owner->id, (int) $this->admin->id, 'admin'],
                [(int) $audit->user_id, (int) $audit->acting_user_id, $audit->auth_method]);
        }
        $this->admin()->post("{$url}/tokens/{$token->id}/revoke")->assertSessionHas('status', 'That token had already been revoked or expired.');
        $this->assertSame(1, AuthAuditLog::where('event', PersonalTokens::REVOKED_EVENT)->count());
    }

    public function test_an_administrator_revokes_everything_one_person_has(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        // A grant from before consent records counts as a connection.
        ApiConsent::query()->delete();
        ApiGrant::query()->update(['scopes' => null]);
        $mine = $this->client;
        $this->client = $this->registration(['client_name' => 'My agent, again'])->json('client_id');
        $this->exchange($this->code())->assertOk();
        $this->token($this->owner);
        $someone = $this->token(User::factory()->create(['user_role' => 'user']));
        $url = "/admin/users/{$this->owner->id}/api-access";

        $this->admin()->get($url)->assertOk()->assertSee('My agent')->assertSee('My agent, again');
        $this->post("{$url}/revoke")->assertSessionHasErrors('confirm');
        $this->assertDatabaseCount('api_grants', 2);
        $this->post("{$url}/revoke", ['confirm' => '1'])->assertStatus(303)->assertRedirect($url);
        $this->renew($tokens, ['client_id' => $mine])->assertBadRequest();
        $this->assertDatabaseCount('api_grants', 0);
        $this->assertDatabaseCount('api_agents', 0);
        $this->assertSame([$someone->id], ApiPersonalToken::pluck('id')->all());
        $audit = AuthAuditLog::where('event', ApiClients::PERSON_REVOKED_EVENT)->sole();
        $this->assertEquals(['connections' => 2, 'personal' => 1, 'registrations' => 2], $audit->metadata);
        $this->assertSame([(int) $this->owner->id, (int) $this->admin->id], [(int) $audit->user_id, (int) $audit->acting_user_id]);
        $this->assertTrue($this->owner->fresh()->canLogin());
    }

    /** @return array<string, array{0: string, 1: string}> */
    public static function routes(): array
    {
        return [
            'clients' => ['GET', '/admin/api-clients'],
            'client' => ['GET', '/admin/api-clients/{fingerprint}'],
            'revoke client' => ['POST', '/admin/api-clients/{fingerprint}/revoke'],
            'person' => ['GET', '/admin/users/{user}/api-access'],
            'revoke person' => ['POST', '/admin/users/{user}/api-access/revoke'],
            'revoke connection' => ['POST', '/admin/users/{user}/api-access/connections/{consent}/revoke'],
            'revoke token' => ['POST', '/admin/users/{user}/api-access/tokens/{token}/revoke'],
        ];
    }

    #[DataProvider('routes')]
    public function test_only_a_provider_administrator_with_a_recent_sign_in_changes_anything(string $method, string $path): void
    {
        $this->exchange($this->code())->assertOk();
        $path = strtr($path, ['{fingerprint}' => $this->fingerprint(), '{user}' => $this->owner->id,
            '{consent}' => ApiConsent::sole()->id, '{token}' => $this->token($this->owner)->id]);
        $body = $method === 'POST' ? ['confirm' => '1'] : [];

        // The owner of the connections, though not an administrator.
        $this->browser()->call($method, $path, $body)->assertForbidden();
        $this->admin->forceFill(['disabled_at' => now()])->save();
        $this->assertNotSame(200, $this->admin()->call($method, $path, $body)->status());
        $this->admin->forceFill(['disabled_at' => null])->save();
        auth()->logout();
        $this->flushSession();
        $this->call($method, $path, $body)->assertRedirect(route('auth-manager.login'));

        $response = $this->admin(recent: false)->call($method, $path, $body);
        if ($method === 'POST') {
            $response->assertStatus(303);
            $this->assertStringContainsString('/sign-in-again?purpose=admin&return=', $response->headers->get('Location'));
        } else {
            $response->assertOk();
        }
        $this->assertNull(ApiConsent::sole()->revoked_at);
        $this->assertDatabaseCount('api_grants', 1);
        $this->assertDatabaseCount('api_personal_tokens', 1);
        $this->assertSame(0, AuthAuditLog::where('event', 'like', 'api\_%revoked')->count());
    }

    public function test_the_service_checks_the_sign_in_itself(): void
    {
        $request = Request::create('/');
        $request->setLaravelSession($this->app['session.store']);
        $request->session()->put(EnsureCredentialVersion::SESSION_KEY, (int) $this->admin->credential_version);
        $this->expectException(HttpResponseException::class);
        app(ApiClients::class)->revokeFingerprint($request, $this->admin, $this->fingerprint());
    }

    public function test_every_route_has_its_own_throttle(): void
    {
        $throttles = collect(Route::getRoutes()->getRoutes())
            ->filter(fn ($route): bool => preg_match('/^auth-manager\.admin\.(api-clients|users\.api-access)/', (string) $route->getName()) === 1)
            ->map(fn ($route): array => array_values(preg_grep('/^throttle:\d+,1,auth-manager\.admin\.api-/', $route->gatherMiddleware())));
        $this->assertCount(7, $throttles);
        $this->assertCount(7, $throttles->flatten()->unique());
    }

    /** The order AgentCredentials::exchange() locks in: another order can deadlock with a refresh. */
    public function test_revocation_takes_people_then_registrations_then_grants(): void
    {
        foreach (['connection', 'person', 'client'] as $kind) {
            $this->client = $this->registration()->json('client_id');
            $this->exchange($this->code())->assertOk();
            $person = "/admin/users/{$this->owner->id}/api-access";
            [$path, $deleted] = match ($kind) {
                'connection' => [$person.'/connections/'.ApiConsent::whereNull('revoked_at')->sole()->id.'/revoke', 'api_grants'],
                'person' => [$person.'/revoke', 'api_grants'],
                'client' => ["/admin/api-clients/{$this->fingerprint()}/revoke", 'api_agents'],
            };
            $this->admin();
            $queries = [];
            DB::listen(function ($query) use (&$queries): void {
                if (preg_match('/^(?:select \* from|select "name", "user_id" from|delete from) "(users|api_agents|api_grants)"/', $query->sql, $match)) {
                    $queries[] = (str_starts_with($query->sql, 'delete') ? 'delete ' : 'lock ').$match[1];
                }
            });
            $this->post($path, ['confirm' => '1'])->assertStatus(303);
            $deletion = array_search('delete '.$deleted, $queries, true);
            $this->assertIsInt($deletion, $kind);
            $before = array_values(array_unique(array_slice($queries, 0, $deletion)));
            $this->assertSame(['lock users', 'lock api_agents'], $before, $kind);
        }
    }

    public function test_the_pages_work_while_agent_connections_are_switched_off(): void
    {
        $this->exchange($this->code())->assertOk();
        config(['auth-manager.api_agents' => false]);
        $this->admin()->get('/admin/api-clients')->assertOk()->assertSee('Agent connections are switched off here.');
        $this->get("/admin/users/{$this->owner->id}/api-access")->assertOk()->assertSee('are switched off here.');
        $this->post("/admin/api-clients/{$this->fingerprint()}/revoke", ['confirm' => '1'])->assertStatus(303);
        $this->assertDatabaseCount('api_agents', 0);
    }
}
