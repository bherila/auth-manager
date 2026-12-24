<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\Connect\ConnectionRequests;
use BWH\AuthManager\Services\Federation\Connect\InstanceConnections;
use BWH\AuthManager\Services\Federation\Connect\InstanceName;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Federation\FederationLimits;
use BWH\AuthManager\Support\PublicAddresses;
use Illuminate\Cache\Events\ForgettingKey;
use Illuminate\Encryption\Encrypter;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Connecting two Auth Manager instances (docs/federation.md, "Connecting two instances"): the
 * instance that signs people in, the instance that asks, and the two together. Synthetic data only.
 */
class FederationConnectionTest extends TestCase
{
    use RefreshDatabase;

    /** The instance that asks to sign people in elsewhere. */
    private const ASKING = 'https://app-id.example.test';

    private const CALLBACK = self::ASKING.'/login/federation/family/callback';

    /** The instance that signs them in, when it is the other side. */
    private const UPSTREAM = 'https://kinship-id.example.test';

    private const SECRET = 'synthetic-handed-over-secret-marker';

    private const DEVICE = 'SyntheticDeviceCode0123456789abcdefghijkl';

    /** What the asking instance answers when the approving one checks that a request is its own. */
    private bool $confirms = true;

    protected function setUp(): void
    {
        parent::setUp();
        Http::preventStrayRequests();
        Http::fake([self::ASKING.'/api/federation/connections/confirm' => fn () => Http::response(['confirmed' => $this->confirms])]);
        config([
            'auth-manager.federation.enabled' => true,
            'auth-manager.federation.allowed_issuers' => [],
            'auth-manager.federation.client_secrets' => ['reference' => 'synthetic-referenced-secret'],
        ]);
    }

    // The instance that signs people in.

    public function test_with_federation_off_no_connection_endpoint_answers(): void
    {
        config(['auth-manager.federation.enabled' => false]);
        $this->getJson('/api/federation/instance')->assertNotFound();
        $this->postJson('/api/federation/connections', $this->request())->assertNotFound();
        $this->postJson('/api/federation/connections/status', ['device_code' => self::DEVICE])->assertNotFound();
        $this->postJson('/api/federation/connections/collect', ['device_code' => self::DEVICE])->assertNotFound();
        $this->postJson('/api/federation/connections/confirm', ['request' => hash('sha256', self::DEVICE), 'issuer' => self::UPSTREAM])->assertNotFound();
        $this->recent($this->admin())->postJson('/api/admin/federation/connection', ['issuer' => self::UPSTREAM])->assertNotFound();
        $this->recent($this->admin())->postJson('/api/admin/federation/connection-requests/find', ['code' => 'x'])->assertNotFound();
    }

    public function test_the_instance_document_names_the_issuer_and_whether_responses_carry_it(): void
    {
        config(['app.name' => 'Example Workspace', 'auth-manager.identity_response_issuer' => false]);
        $this->getJson('/api/federation/instance')->assertOk()->assertHeader('Cache-Control', 'no-store, private')
            ->assertExactJson(['contract_version' => 1, 'issuer' => config('auth-manager.issuer'), 'name' => 'Example Workspace', 'response_issuer' => false]);
        config(['auth-manager.identity_response_issuer' => true]);
        $this->getJson('/api/federation/instance')->assertJsonPath('response_issuer', true);
    }

    public function test_an_approved_request_registers_the_client_and_hands_over_a_secret_only_then(): void
    {
        $admin = $this->admin();
        $group = AccessGroup::query()->create(['name' => 'Kinship']);
        $member = User::factory()->create();
        $other = User::factory()->create();
        DB::table('access_group_members')->insert(['access_group_id' => $group->id, 'subject' => $member->id, 'created_at' => now(), 'updated_at' => now()]);

        $opened = $this->postJson('/api/federation/connections', $this->request())->assertCreated()->json();
        $this->assertMatchesRegularExpression('/\A[2-9B-Z]{3}-[2-9B-Z]{3}-[2-9B-Z]{3}\z/', $opened['user_code']);
        $this->assertSame(['pending', ConnectionRequests::TTL], array_values($this->statusOf($opened)));
        $this->collect($opened)->assertConflict();
        $this->assertSame(0, PassportClient::query()->count(), 'asking registers nothing');

        // Typed as people type: lower case, spaces for dashes.
        $typed = str_replace('-', ' ', strtolower($opened['user_code']));
        $this->recent($admin)->postJson('/api/admin/federation/connection-requests/find', ['code' => $typed])->assertOk()
            ->assertJsonPath('request.name', 'Example App')->assertJsonPath('request.issuer', self::ASKING)
            ->assertJsonPath('request.redirect_uri', self::CALLBACK)->assertJsonPath('request.existing', null)
            ->assertJsonMissing(['device_code' => $opened['device_code']]);
        $this->travel(20)->minutes();
        $this->recent($admin)->postJson('/api/admin/federation/connection-requests/approve', ['code' => $typed, 'access' => 'group', 'group' => $group->id])
            ->assertCreated()->assertJsonPath('application.key', 'app-id-example-test');

        $client = PassportClient::query()->sole();
        $this->assertSame([self::CALLBACK], $client->redirect_uris);
        $this->assertSame(['identity:read'], $client->scopes);
        $this->assertSame(['authorization_code', 'refresh_token'], $client->grant_types);
        $application = RegisteredApplication::query()->sole();
        $this->assertSame(self::ASKING, $application->launch_url);
        $this->assertSame(['group'], ApplicationAccessEntry::query()->pluck('principal')->all());
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $member->id, 'oauth_client_id' => $client->id]);
        $this->assertDatabaseMissing('oauth_client_grants', ['subject' => $other->id]);

        // The approval starts a new period to finish in.
        $this->assertSame(['approved', ConnectionRequests::TTL], array_values($this->statusOf($opened)));
        $first = $this->collect($opened)->assertOk()->assertJsonPath('client_id', $client->id)->json('client_secret');
        $this->assertTrue(Hash::check($first, $client->fresh()->secret));
        // After a lost response the same code collects again; the new secret replaces the old.
        $second = $this->collect($opened)->assertOk()->json('client_secret');
        $this->assertNotSame($first, $second);
        $this->assertTrue(Hash::check($second, $client->fresh()->secret));
        $this->assertFalse(Hash::check($first, $client->fresh()->secret));

        $this->travel(31)->minutes();
        $this->collect($opened)->assertConflict();
        $this->assertSame('expired', $this->statusOf($opened)['status']);

        $audit = AuthAuditLog::query()->where('event', 'like', 'federation_connection_%')->orderBy('id')->get();
        $this->assertSame(['federation_connection_approved', 'federation_connection_collected', 'federation_connection_collected'], $audit->pluck('event')->all());
        $this->assertSame($admin->id, (int) $audit[0]->acting_user_id);
        $log = AuthAuditLog::query()->get()->toJson();
        foreach ([$first, $second, $opened['device_code'], $opened['user_code']] as $credential) {
            $this->assertStringNotContainsString($credential, $log);
        }
    }

    public function test_a_code_works_once_and_a_denied_request_is_never_collected(): void
    {
        $admin = $this->admin();
        $opened = $this->postJson('/api/federation/connections', $this->request())->json();
        $this->recent($admin)->postJson('/api/admin/federation/connection-requests/deny', ['code' => $opened['user_code']])->assertNoContent();
        $this->assertSame('denied', $this->statusOf($opened)['status']);
        $this->collect($opened)->assertConflict();
        $this->approve($admin, $opened)->assertUnprocessable()->assertJsonValidationErrors('code');

        $again = $this->postJson('/api/federation/connections', $this->request())->json();
        $this->approve($admin, $again)->assertCreated();
        $this->approve($admin, $again)->assertUnprocessable()->assertJsonValidationErrors('code');
        $this->assertSame(1, PassportClient::query()->count());
        $this->assertSame([ApplicationAccessEntry::PRINCIPAL_ALL_USERS], ApplicationAccessEntry::query()->pluck('principal')->all());
    }

    public function test_connecting_again_renews_the_client_and_keeps_its_access_list(): void
    {
        $admin = $this->admin();
        $opened = $this->postJson('/api/federation/connections', $this->request())->json();
        $this->approve($admin, $opened, [])->assertUnprocessable()->assertJsonValidationErrors('access');
        $this->approve($admin, $opened, ['access' => 'nobody'])->assertCreated();
        $this->assertSame(0, ApplicationAccessEntry::query()->count(), 'nobody means an empty list');
        $first = $this->collect($opened)->json();

        $again = $this->postJson('/api/federation/connections', $this->request())->json();
        $this->recent($admin)->postJson('/api/admin/federation/connection-requests/find', ['code' => $again['user_code']])
            ->assertJsonPath('request.existing', ['key' => 'app-id-example-test', 'name' => 'Example App']);
        // Approving names what was shown: a choice made for a new application isn't dropped silently.
        $this->approve($admin, $again)->assertUnprocessable()->assertJsonValidationErrors('code');
        $this->approve($admin, $again, ['renew' => 'another-application'])->assertUnprocessable()->assertJsonValidationErrors('code');
        $this->approve($admin, $again, ['renew' => 'app-id-example-test', 'access' => 'all_users'])->assertUnprocessable()->assertJsonValidationErrors('renew');
        $this->approve($admin, $again, ['renew' => 'app-id-example-test'])->assertCreated()->assertJsonPath('application.key', 'app-id-example-test');
        $this->assertTrue(Hash::check($first['client_secret'], PassportClient::query()->sole()->secret), 'the old secret works until the new one is collected');
        $second = $this->collect($again)->assertJsonPath('client_id', $first['client_id'])->json();
        $this->assertTrue(Hash::check($second['client_secret'], PassportClient::query()->sole()->secret));
        $this->assertSame(0, ApplicationAccessEntry::query()->count());
        $this->assertSame(1, RegisteredApplication::query()->count());

        // Another callback at the same address is another connection.
        $other = $this->postJson('/api/federation/connections', $this->request(['redirect_uri' => self::ASKING.'/login/federation/other/callback']))->json();
        $this->approve($admin, $other)->assertCreated()->assertJsonPath('application.key', 'app-id-example-test-2');
    }

    public function test_a_request_the_named_instance_does_not_confirm_is_never_approved(): void
    {
        $admin = $this->admin();
        $opened = $this->postJson('/api/federation/connections', $this->request())->json();
        $this->approve($admin, $opened)->assertCreated();
        $secret = $this->collect($opened)->json('client_secret');

        // Anyone can open a request with the same address and callback.
        $forged = $this->postJson('/api/federation/connections', $this->request())->json();
        $this->confirms = false;
        $this->approve($admin, $forged, ['renew' => 'app-id-example-test'])->assertUnprocessable()->assertJsonValidationErrors('code');
        $this->collect($forged)->assertConflict();
        $this->assertTrue(Hash::check($secret, PassportClient::query()->sole()->secret), 'the connected instance keeps its secret');
        Http::assertSent(fn (HttpRequest $request): bool => $request->data() === ['request' => hash('sha256', $forged['device_code']), 'issuer' => config('auth-manager.issuer')]);
        // It isn't used up: the instance may have been unreachable for a moment.
        $this->assertSame('pending', $this->statusOf($forged)['status']);
    }

    public function test_an_instance_confirms_only_the_request_it_is_waiting_on_there(): void
    {
        $this->fakeUpstream();
        $admin = $this->admin();
        $confirms = fn (string $issuer = self::UPSTREAM, string $code = self::DEVICE): bool => $this->postJson('/api/federation/connections/confirm', ['request' => hash('sha256', $code), 'issuer' => $issuer])
            ->assertOk()->json('confirmed');
        $this->assertFalse($confirms());
        $this->start($admin, self::UPSTREAM)->assertCreated();
        $this->assertTrue($confirms());
        $this->assertFalse($confirms(code: 'another-code'));
        // Someone in the middle who passes the request on to a third instance is not confirmed there.
        $this->assertFalse($confirms('https://third-id.example.test'));
        $this->finish($this->rule())->assertCreated();
        $this->assertFalse($confirms());
        $this->postJson('/api/federation/connections/confirm', ['request' => self::DEVICE, 'issuer' => self::UPSTREAM])->assertUnprocessable();
    }

    public function test_only_the_latest_approval_of_a_client_collects(): void
    {
        $admin = $this->admin();
        $older = $this->postJson('/api/federation/connections', $this->request())->json();
        $newer = $this->postJson('/api/federation/connections', $this->request())->json();
        $this->approve($admin, $older)->assertCreated();
        $this->approve($admin, $newer, ['renew' => 'app-id-example-test'])->assertCreated();
        $secret = $this->collect($newer)->assertOk()->json('client_secret');
        $this->collect($older)->assertConflict();
        $this->assertSame('expired', $this->statusOf($older)['status']);
        $this->assertTrue(Hash::check($secret, PassportClient::query()->sole()->secret));
    }

    public function test_a_client_moved_to_another_application_is_not_collected(): void
    {
        $admin = $this->admin();
        $opened = $this->postJson('/api/federation/connections', $this->request())->json();
        $this->approve($admin, $opened)->assertCreated();
        RegisteredApplication::query()->sole()->forceFill(['key' => 'another-application'])->save();
        $this->collect($opened)->assertConflict();
        RegisteredApplication::query()->sole()->clients()->detach();
        $this->collect($opened)->assertConflict();
    }

    public function test_a_failed_approval_leaves_the_request_waiting_and_registers_nothing(): void
    {
        $admin = $this->admin();
        $opened = $this->postJson('/api/federation/connections', $this->request())->json();
        $this->approve($admin, $opened, ['access' => 'group', 'group' => 999])->assertNotFound();
        $this->approve($admin, $opened, ['access' => 'group'])->assertUnprocessable()->assertJsonValidationErrors('group');
        $this->approve($admin, $opened, ['access' => 'everyone'])->assertUnprocessable()->assertJsonValidationErrors('access');
        $this->assertSame(0, PassportClient::query()->count());
        $this->assertSame(0, RegisteredApplication::query()->count());
        $this->assertSame('pending', $this->statusOf($opened)['status']);
    }

    public function test_only_a_recently_signed_in_administrator_decides(): void
    {
        $opened = $this->postJson('/api/federation/connections', $this->request())->json();
        $admin = $this->admin();
        foreach (['find' => [], 'approve' => ['access' => 'all_users'], 'deny' => []] as $action => $input) {
            $url = '/api/admin/federation/connection-requests/'.$action;
            $input['code'] = $opened['user_code'];
            $this->recent(User::factory()->create())->postJson($url, $input)->assertForbidden();
            $this->stale($admin)->postJson($url, $input)->assertForbidden()->assertJsonPath('error', 'fresh_sign_in_required');
        }
        $this->assertSame('pending', $this->statusOf($opened)['status']);
        $this->assertSame(0, PassportClient::query()->count());
    }

    /** @param array<string, string> $overrides */
    #[DataProvider('refusedRequests')]
    public function test_a_request_must_name_its_own_federation_callback(array $overrides, string $field): void
    {
        $this->postJson('/api/federation/connections', $this->request($overrides))->assertUnprocessable()->assertJsonValidationErrors($field);
    }

    /** @return array<string, array{array<string, string>, string}> */
    public static function refusedRequests(): array
    {
        return [
            'another host' => [['redirect_uri' => 'https://elsewhere.example.test/login/federation/family/callback'], 'redirect_uri'],
            'a host the issuer is a prefix of' => [['redirect_uri' => self::ASKING.'.evil.example.test/login/federation/family/callback'], 'redirect_uri'],
            'another path' => [['redirect_uri' => self::ASKING.'/open-redirect'], 'redirect_uri'],
            'a path that climbs' => [['redirect_uri' => self::ASKING.'/login/federation/../callback'], 'redirect_uri'],
            'a trailing newline' => [['redirect_uri' => self::CALLBACK."\nx"], 'issuer'],
            'a query' => [['redirect_uri' => self::CALLBACK.'?next=x'], 'issuer'],
            'plain http' => [['issuer' => 'http://app-id.example.test', 'redirect_uri' => 'http://app-id.example.test/login/federation/family/callback'], 'issuer'],
            'a name that changes direction' => [['name' => "Example\u{202E}App"], 'name'],
            'no name' => [['name' => ''], 'name'],
        ];
    }

    public function test_an_instance_cannot_connect_to_itself(): void
    {
        $issuer = config('auth-manager.issuer');
        $this->postJson('/api/federation/connections', $this->request(['issuer' => $issuer, 'redirect_uri' => $issuer.'/login/federation/family/callback']))
            ->assertUnprocessable()->assertJsonValidationErrors('issuer');
    }

    public function test_opening_requests_is_throttled(): void
    {
        for ($i = 0; $i < 10; $i++) {
            $this->postJson('/api/federation/connections', $this->request())->assertCreated();
        }
        $this->postJson('/api/federation/connections', $this->request())->assertTooManyRequests();
    }

    // The instance that asks.

    public function test_connecting_creates_the_provider_and_rule_with_an_encrypted_secret(): void
    {
        $this->fakeUpstream();
        $admin = $this->admin();
        $start = $this->recent($admin)->postJson('/api/admin/federation/connection', ['issuer' => ' Kinship-ID.example.test/ '])->assertCreated()
            ->assertJsonPath('connection.id', fn (string $id): bool => strlen($id) === 20)->assertJson(['connection' => [
                'issuer' => self::UPSTREAM, 'name' => 'Kinship Directory', 'response_issuer' => true, 'reconnect' => false,
                'user_code' => 'K7Q-4MX-29P', 'expires_at' => now()->timestamp + 1800, 'interval' => 5,
            ]]);
        $this->assertStringNotContainsString(self::DEVICE, $start->getContent());
        $stored = Cache::get('auth-manager:federation-connection:asking:'.$admin->id.':'.hash('sha256', $start->json('connection.id')));
        $this->assertIsString($stored);
        $this->assertStringNotContainsString(self::DEVICE, $stored);
        Http::assertSent(fn (HttpRequest $request): bool => $request->url() === self::UPSTREAM.'/api/federation/connections'
            && $request['issuer'] === config('auth-manager.issuer')
            && $request['redirect_uri'] === config('auth-manager.issuer').'/login/federation/kinship-id-example-test/callback');
        $this->getJson('/api/admin/federation/connection')->assertJsonPath('connection.user_code', 'K7Q-4MX-29P');
        $this->checkStatus()->assertExactJson(['status' => 'approved']);

        $this->finish($this->rule())->assertCreated()->assertJsonPath('provider', 'kinship-id-example-test');
        $provider = IdentityProvider::query()->sole();
        $this->assertSame([self::UPSTREAM, 'Kinship Directory', 'auth_manager', 'upstream-client', 'required', true, null],
            [$provider->issuer, $provider->display_name, $provider->type, $provider->client_id, $provider->callback_issuer_policy, $provider->enabled, $provider->client_secret_reference]);
        $stored = DB::table('identity_providers')->value('client_secret');
        $this->assertStringNotContainsString(self::SECRET, $stored);
        $this->assertSame(self::SECRET, Crypt::decryptString($stored));
        $this->assertTrue(app(FederatedSignIn::class)->usable($provider));
        $this->assertSame('family.example.test', SignInRule::query()->sole()->domains->sole()->domain);

        // Nothing shows it again, and the request is forgotten.
        $page = $this->getJson('/api/admin/federation')->assertJsonPath('providers.0.client_secret_configured', true)
            ->assertJsonPath('providers.0.client_secret_stored', true)->assertJsonPath('providers.0.client_secret_reference', null);
        foreach ([$page->getContent(), $provider->toJson(), AuthAuditLog::query()->get()->toJson()] as $text) {
            $this->assertStringNotContainsString(self::SECRET, $text);
            $this->assertStringNotContainsString($stored, $text);
        }
        $this->getJson('/api/admin/federation/connection')->assertExactJson(['connection' => null]);
        $this->finish($this->rule())->assertUnprocessable();
    }

    public function test_reconnecting_renews_the_client_and_keeps_the_rules_and_links(): void
    {
        $this->fakeUpstream();
        $admin = $this->admin();
        $provider = $this->provider();
        $provider->forceFill(['client_id' => 'old-client', 'client_secret' => null, 'client_secret_reference' => 'reference', 'callback_issuer_policy' => 'when_present', 'enabled' => false])->save();
        $this->recent($admin)->postJson('/api/admin/federation/rules', ['provider' => 'kinship', ...$this->rule()])->assertCreated();
        $this->start($admin, self::UPSTREAM)->assertCreated()->assertJsonPath('connection.reconnect', true);
        Http::assertSent(fn (HttpRequest $request): bool => str_ends_with((string) ($request['redirect_uri'] ?? ''), '/login/federation/kinship/callback'));
        $this->finish()->assertCreated()->assertExactJson(['provider' => 'kinship', 'rule' => null]);
        $renewed = IdentityProvider::query()->sole();
        $this->assertSame([$provider->id, 'upstream-client', null, self::SECRET, 'required'],
            [$renewed->id, $renewed->client_id, $renewed->client_secret_reference, $renewed->client_secret, $renewed->callback_issuer_policy]);
        $this->assertFalse($renewed->enabled, 'a declared outage stays declared');
        $this->assertSame(1, SignInRule::query()->count());

        // The same client again, with only its secret replaced, is still a change.
        $this->start($admin, self::UPSTREAM)->assertCreated();
        DB::table('identity_providers')->update(['client_secret' => null]);
        $this->finish()->assertCreated();
        $this->assertSame(self::SECRET, IdentityProvider::query()->sole()->client_secret);
    }

    public function test_reconnecting_replaces_a_secret_this_application_key_cannot_read(): void
    {
        $this->fakeUpstream();
        $admin = $this->admin();
        $this->provider();
        $unreadable = (new Encrypter(random_bytes(32), 'AES-256-CBC'))->encryptString('synthetic-old-secret');
        DB::table('identity_providers')->update(['client_secret' => $unreadable]);
        $this->start($admin, self::UPSTREAM)->assertCreated();
        $this->finish()->assertCreated();
        $this->assertSame(self::SECRET, IdentityProvider::query()->sole()->client_secret);
    }

    public function test_two_administrators_cannot_finish_for_the_same_instance_together(): void
    {
        $free = null;
        Http::fake([self::UPSTREAM.'/api/federation/connections/collect' => function () use (&$free) {
            $free = Cache::lock('auth-manager:federation-connection:finish:'.hash('sha256', self::UPSTREAM), 5)->get();

            return Http::response(['client_id' => 'upstream-client', 'client_secret' => self::SECRET]);
        }]);
        $this->fakeUpstream();
        $admin = $this->admin();
        $this->provider();
        $this->start($admin, self::UPSTREAM)->assertCreated();
        $this->finish()->assertCreated();
        $this->assertFalse($free, 'another administrator waits until the new secret is stored');
    }

    public function test_a_page_showing_a_replaced_connection_cannot_act_on_the_new_one(): void
    {
        $this->fakeUpstream();
        $admin = $this->admin();
        $first = $this->start($admin, self::UPSTREAM)->assertCreated()->json('connection.id');
        $second = $this->start($admin, self::UPSTREAM)->assertCreated()->json('connection.id');
        $url = '/api/admin/federation/connection';
        $this->postJson($url.'/finish', ['connection' => $first, ...$this->rule()])->assertUnprocessable()->assertJsonValidationErrors('issuer');
        $this->getJson($url.'/status?connection='.$first)->assertUnprocessable();
        $this->deleteJson($url, ['connection' => $first])->assertNoContent();
        $this->getJson($url)->assertJsonPath('connection.id', $second);
        $this->assertSame(0, IdentityProvider::query()->count());
        $this->postJson($url.'/finish', $this->rule())->assertUnprocessable()->assertJsonValidationErrors('connection');
    }

    public function test_cancelling_leaves_a_connection_started_at_the_same_moment(): void
    {
        $this->fakeUpstream();
        $admin = $this->admin();
        $first = $this->start($admin, self::UPSTREAM)->assertCreated()->json('connection.id');
        $second = null;
        Event::listen(function (ForgettingKey $event) use ($admin, &$second): void {
            if ($second === null && str_contains($event->key, 'federation-connection:asking:')) {
                $second = '';
                $second = $this->start($admin, self::UPSTREAM)->assertCreated()->json('connection.id');
            }
        });
        $this->deleteJson('/api/admin/federation/connection', ['connection' => $first])->assertNoContent();
        $this->assertNotEmpty($second);
        $this->getJson('/api/admin/federation/connection')->assertJsonPath('connection.id', $second);
    }

    public function test_a_provider_moved_to_another_issuer_while_collecting_keeps_its_own_secret(): void
    {
        Http::fake([self::UPSTREAM.'/api/federation/connections/collect' => function () {
            DB::table('identity_providers')->update(['issuer' => 'https://moved-id.example.test', 'client_secret' => null]);

            return Http::response(['client_id' => 'upstream-client', 'client_secret' => self::SECRET]);
        }]);
        $this->fakeUpstream();
        $admin = $this->admin();
        $this->provider();
        $this->start($admin, self::UPSTREAM)->assertCreated();
        $this->finish()->assertUnprocessable()->assertJsonValidationErrors('issuer');
        $this->assertNull(IdentityProvider::query()->sole()->client_secret);
    }

    public function test_a_provider_added_or_removed_meanwhile_starts_the_connection_over(): void
    {
        $this->fakeUpstream();
        $admin = $this->admin();
        $this->start($admin, self::UPSTREAM)->assertCreated();
        $this->provider();
        $this->finish($this->rule())->assertUnprocessable()->assertJsonValidationErrors('issuer');
        $this->start($admin, self::UPSTREAM)->assertCreated();
        IdentityProvider::query()->delete();
        $this->finish()->assertUnprocessable()->assertJsonValidationErrors('issuer');
        $this->assertSame(0, IdentityProvider::query()->count());
    }

    public function test_a_response_issuer_is_only_required_when_the_instance_sends_one(): void
    {
        $this->fakeUpstream(['response_issuer' => false]);
        $this->recent($this->admin())->postJson('/api/admin/federation/connection', ['issuer' => self::UPSTREAM])->assertCreated();
        $this->finish($this->rule())->assertCreated();
        $this->assertSame('when_present', IdentityProvider::query()->sole()->callback_issuer_policy);
    }

    public function test_a_refused_rule_adds_nothing_and_finishing_again_works(): void
    {
        $this->fakeUpstream();
        $this->recent($this->admin())->postJson('/api/admin/federation/connection', ['issuer' => self::UPSTREAM])->assertCreated();
        $this->finish($this->rule(['mode' => 'required']))->assertUnprocessable()->assertJsonValidationErrors('mode');
        $this->finish($this->rule(['domain' => 'not a domain']))->assertUnprocessable();
        $this->finish($this->rule(['automatic_linking' => true]))->assertUnprocessable()->assertJsonValidationErrors('automatic_linking');
        $this->assertSame(0, IdentityProvider::query()->count());
        $this->finish($this->rule())->assertCreated();
    }

    public function test_a_second_finish_does_not_replace_the_first_secret(): void
    {
        $this->fakeUpstream();
        $admin = $this->admin();
        $this->recent($admin)->postJson('/api/admin/federation/connection', ['issuer' => self::UPSTREAM])->assertCreated();
        $this->finish($this->rule())->assertCreated();
        Http::assertSentCount(3);
        $this->finish($this->rule())->assertUnprocessable()->assertJsonValidationErrors('issuer');
        Http::assertSentCount(3);
    }

    public function test_starting_and_finishing_need_a_recent_sign_in_and_waiting_does_not(): void
    {
        $this->fakeUpstream();
        $admin = $this->admin();
        $this->stale($admin)->postJson('/api/admin/federation/connection', ['issuer' => self::UPSTREAM])->assertForbidden();
        Http::assertNothingSent();
        $this->recent($admin)->postJson('/api/admin/federation/connection', ['issuer' => self::UPSTREAM])->assertCreated();
        $this->stale($admin)->checkStatus()->assertOk();
        $sent = count(Http::recorded());
        $this->stale($admin)->finish($this->rule())->assertForbidden()->assertJsonPath('error', 'fresh_sign_in_required');
        Http::assertSentCount($sent);
        // Another administrator does not inherit it.
        $this->recent($this->admin())->getJson('/api/admin/federation/connection')->assertExactJson(['connection' => null]);
        $id = $this->recent($admin)->getJson('/api/admin/federation/connection')->json('connection.id');
        $this->recent($admin)->deleteJson('/api/admin/federation/connection', ['connection' => $id])->assertNoContent();
        $this->getJson('/api/admin/federation/connection')->assertExactJson(['connection' => null]);
    }

    public function test_deployment_limits_are_checked_before_any_request(): void
    {
        $this->fakeUpstream();
        $admin = $this->admin();
        config(['auth-manager.federation.allowed_issuers' => ['https://other-id.example.test']]);
        $this->start($admin, self::UPSTREAM)->assertUnprocessable()->assertJsonValidationErrors('issuer');
        config(['auth-manager.federation.allowed_issuers' => []]);
        foreach ([config('auth-manager.issuer'), 'http://kinship-id.example.test', 'https://user@kinship-id.example.test', self::UPSTREAM.'?a=b'] as $address) {
            $this->start($admin, $address)->assertUnprocessable()->assertJsonValidationErrors('issuer');
        }
        Http::assertNothingSent();
    }

    public function test_an_address_that_is_not_an_instance_is_explained(): void
    {
        $admin = $this->admin();
        $answers = [
            ['not found', 404, 'did not answer as an Auth Manager'],
            ['<html></html>', 200, 'did not answer as an Auth Manager'],
            ['', 302, 'did not answer as an Auth Manager'],
            ['', 503, 'busy or unavailable'],
            [$this->instanceDocument(['issuer' => 'https://real-id.example.test']), 200, 'calls itself https://real-id.example.test'],
            [$this->instanceDocument(['name' => "Kin\u{202E}ship"]), 200, 'did not answer as an Auth Manager'],
            [$this->instanceDocument(['contract_version' => 2]), 200, 'did not answer as an Auth Manager'],
        ];
        $sequence = Http::fakeSequence(self::UPSTREAM.'/*');
        foreach ($answers as [$body, $status]) {
            $sequence->push($body, $status, $status === 302 ? ['Location' => 'https://elsewhere.example.test'] : []);
        }
        foreach ($answers as [, , $message]) {
            $this->assertStringContainsString($message, $this->start($admin, self::UPSTREAM)->assertUnprocessable()->json('errors.issuer.0'));
        }
        $this->assertNull($this->getJson('/api/admin/federation/connection')->json('connection'));
    }

    public function test_a_stored_secret_goes_with_its_client_and_gives_way_to_a_reference(): void
    {
        $admin = $this->admin();
        $url = '/api/admin/federation/providers/kinship';
        foreach ([['client_id' => 'another-client'], ['issuer' => 'https://moved-id.example.test'], ['client_secret_reference' => 'reference']] as $change) {
            $provider = $this->provider();
            $this->recent($admin)->patchJson($url, ['display_name' => 'Renamed'])->assertOk()->assertJsonPath('provider.client_secret_stored', true);
            $this->recent($admin)->patchJson($url, $change)->assertOk()->assertJsonPath('provider.client_secret_stored', false);
            $this->assertNull(DB::table('identity_providers')->value('client_secret'));
            $this->assertContains('client_secret', AuthAuditLog::query()->where('event', 'identity_provider_updated')->latest('id')->first()->metadata['changed_fields']);
            $provider->delete();
        }
    }

    public function test_a_secret_another_application_key_encrypted_counts_as_none(): void
    {
        $provider = $this->provider();
        $other = new Encrypter(random_bytes(32), config('app.cipher'));
        DB::table('identity_providers')->update(['client_secret' => $other->encryptString(self::SECRET)]);
        $this->assertNull(app(FederationLimits::class)->clientSecret($provider->fresh()));
        $this->assertFalse(app(FederatedSignIn::class)->usable($provider->fresh()));
        $this->recent($this->admin())->getJson('/api/admin/federation')->assertOk()
            ->assertJsonPath('providers.0.client_secret_configured', false)->assertJsonPath('providers.0.client_secret_stored', true);
    }

    // The two together: every answer one side gives is what the other accepts.

    public function test_the_two_sides_agree(): void
    {
        $admin = $this->admin();
        $asking = config('auth-manager.issuer');
        $as = function (string $issuer, string $name): void {
            config(['auth-manager.issuer' => $issuer, 'app.name' => $name]);
        };
        $as(self::UPSTREAM, 'Kinship Directory');
        $instance = $this->getJson('/api/federation/instance')->json();
        $opened = $this->postJson('/api/federation/connections', $this->request([
            'issuer' => $asking, 'redirect_uri' => $asking.'/login/federation/'.InstanceName::key(self::UPSTREAM).'/callback',
        ]))->assertCreated()->json();
        $status = $client = [];
        Http::fake([
            self::UPSTREAM.'/api/federation/instance' => Http::response($instance),
            self::UPSTREAM.'/api/federation/connections' => Http::response($opened, 201),
            self::UPSTREAM.'/api/federation/connections/status' => function () use (&$status) {
                return Http::response($status);
            },
            self::UPSTREAM.'/api/federation/connections/collect' => function () use (&$client) {
                return Http::response($client);
            },
            $asking.'/api/federation/connections/confirm' => fn (HttpRequest $request) => Http::response(['confirmed' => app(InstanceConnections::class)->confirms($request['request'], $request['issuer'])]),
        ]);
        $as($asking, 'Example App');
        $this->start($admin, self::UPSTREAM)->assertCreated()->assertJsonPath('connection.user_code', $opened['user_code']);

        $as(self::UPSTREAM, 'Kinship Directory');
        $this->approve($admin, $opened)->assertCreated();
        $status = $this->statusOf($opened);
        $client = $this->collect($opened)->json();

        $as($asking, 'Example App');
        $this->recent($admin)->checkStatus()->assertExactJson(['status' => 'approved']);
        $this->finish($this->rule())->assertCreated();
        $provider = IdentityProvider::query()->sole();
        $this->assertSame([FederatedSignIn::callbackUrl($provider)], PassportClient::query()->sole()->redirect_uris);
        $this->assertTrue(Hash::check(app(FederationLimits::class)->clientSecret($provider), PassportClient::query()->sole()->secret));
    }

    public function test_keys_come_from_the_address(): void
    {
        $this->assertSame('id-example-test', InstanceName::key('https://id.example.test'));
        $this->assertSame('example-test-auth', InstanceName::key('https://example.test/auth'));
        $this->assertSame('id-127-0-0-1', InstanceName::key('http://127.0.0.1'));
        $this->assertMatchesRegularExpression(IdentityProvider::KEY_PATTERN, InstanceName::key('https://'.str_repeat('long-', 12).'x.example.test').'-99');
    }

    /** @param array<string, mixed> $instance */
    private function fakeUpstream(array $instance = []): void
    {
        Http::fake([
            self::UPSTREAM.'/api/federation/instance' => Http::response($this->instanceDocument($instance)),
            self::UPSTREAM.'/api/federation/connections' => Http::response(['device_code' => self::DEVICE, 'user_code' => 'K7Q-4MX-29P', 'expires_in' => 1800, 'interval' => 5], 201),
            self::UPSTREAM.'/api/federation/connections/status' => Http::response(['status' => 'approved', 'expires_in' => 1800]),
            self::UPSTREAM.'/api/federation/connections/collect' => Http::response(['client_id' => 'upstream-client', 'client_secret' => self::SECRET]),
        ]);
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function instanceDocument(array $overrides = []): array
    {
        return ['contract_version' => 1, 'issuer' => self::UPSTREAM, 'name' => 'Kinship Directory', 'response_issuer' => true, ...$overrides];
    }

    /**
     * @param  array<string, string>  $overrides
     * @return array<string, string>
     */
    private function request(array $overrides = []): array
    {
        return ['issuer' => self::ASKING, 'name' => 'Example App', 'redirect_uri' => self::CALLBACK, ...$overrides];
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function rule(array $overrides = []): array
    {
        return ['domain' => 'family.example.test', 'aliases' => [], 'enabled' => true, 'mode' => 'preferred', 'upstream_prompt' => 'confirm',
            'fallback_mode' => 'provider_disabled', 'fallback_methods' => ['passkey'], 'refresh_window_days' => 7, ...$overrides];
    }

    private function provider(): IdentityProvider
    {
        $provider = new IdentityProvider;
        $provider->forceFill(['key' => 'kinship', 'display_name' => 'Kinship Directory', 'type' => IdentityProvider::TYPE_AUTH_MANAGER, 'issuer' => self::UPSTREAM,
            'client_id' => 'upstream-client', 'client_secret' => self::SECRET, 'enabled' => true, 'callback_issuer_policy' => 'required'])->save();

        return $provider;
    }

    /** @param array<string, mixed> $opened
     * @return array<string, mixed> */
    private function statusOf(array $opened): array
    {
        return $this->postJson('/api/federation/connections/status', ['device_code' => $opened['device_code']])->assertOk()->json();
    }

    /** @param array<string, mixed> $input */
    private function finish(array $input = []): TestResponse
    {
        return $this->postJson('/api/admin/federation/connection/finish', ['connection' => $this->connectionId(), ...$input]);
    }

    private function checkStatus(): TestResponse
    {
        return $this->getJson('/api/admin/federation/connection/status?connection='.$this->connectionId());
    }

    /** The id the page would hold for the connection this administrator is waiting on. */
    private function connectionId(): string
    {
        return $this->getJson('/api/admin/federation/connection')->json('connection.id') ?? 'none';
    }

    /** @param array<string, mixed> $opened */
    private function collect(array $opened): TestResponse
    {
        return $this->postJson('/api/federation/connections/collect', ['device_code' => $opened['device_code']]);
    }

    /**
     * @param  array<string, mixed>  $opened
     * @param  array<string, mixed>  $input
     */
    private function approve(User $admin, array $opened, array $input = ['access' => 'all_users']): TestResponse
    {
        return $this->recent($admin)->postJson('/api/admin/federation/connection-requests/approve', ['code' => $opened['user_code'], ...$input]);
    }

    private function start(User $admin, string $address): TestResponse
    {
        return $this->recent($admin)->postJson('/api/admin/federation/connection', ['issuer' => $address]);
    }

    private function admin(): User
    {
        return User::factory()->create(['user_role' => 'admin']);
    }

    private function recent(User $actor): static
    {
        return $this->signedIn($actor, now()->timestamp);
    }

    private function stale(User $actor): static
    {
        return $this->signedIn($actor, now()->subDay()->timestamp);
    }

    private function signedIn(User $actor, int $at): static
    {
        return $this->actingAs($actor)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $actor->credential_version,
            RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $actor->id, 'authenticated_at' => $at],
        ]);
    }

    public function test_an_instance_that_resolves_to_a_private_address_is_never_contacted(): void
    {
        $this->fakeUpstream();
        $this->withPrivateDns();

        $this->start($this->admin(), 'https://family.example.test')->assertUnprocessable()->assertJsonValidationErrors('issuer');
        Http::assertNothingSent();
    }

    public function test_approving_never_contacts_an_asker_on_a_private_address(): void
    {
        $opened = $this->postJson('/api/federation/connections', $this->request())->assertCreated()->json();
        Http::fake();
        $this->withPrivateDns();

        $this->approve($this->admin(), $opened)->assertUnprocessable()->assertJsonValidationErrors('code');
        Http::assertNothingSent();
    }

    private function withPrivateDns(): void
    {
        $this->app->instance(PublicAddresses::class, new class extends PublicAddresses
        {
            public function resolve(string $host): array
            {
                return [];
            }
        });
    }
}
