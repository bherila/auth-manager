<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\OAuth\DelegatedAccess\ActorAssertionVerifier;
use BWH\Auth\OAuth\DelegatedAccess\DelegatedAccessException;
use BWH\Auth\OAuth\DelegatedAccess\DelegatedContract;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\DelegatedAccess\DelegatedAccessTransport;
use BWH\AuthManager\Services\DelegatedAccess\TransportClock;
use BWH\AuthManager\Support\DelegatedAccessPermissions;
use BWH\AuthManager\Support\FreshSignIn;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\FnStream;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Psr7\Utils;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Foundation\Testing\RefreshDatabaseState;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Events\ConnectionFailed;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request as ClientRequest;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Tests\Concerns\DelegatesAdministration;
use Tests\Fixtures\ReferenceAccessAdapter;
use Tests\Fixtures\UsesDurableNonces;
use Tests\TestCase;

class DelegatedAccessTransportTest extends TestCase
{
    use DatabaseMigrations;
    use DelegatesAdministration;
    use UsesDurableNonces;

    public function runDatabaseMigrations(): void
    {
        // Each SQLite in-memory test owns committed state; do not wrap writes in a
        // transaction or exercise unrelated migration down() paths during teardown.
        $this->refreshTestDatabase();
        $this->beforeApplicationDestroyed(function (): void {
            RefreshDatabaseState::$migrated = false;
        });
    }

    private string $keyPath;

    private string $publicKey;

    private User $actor;

    private PassportClient $client;

    private Request $request;

    protected function setUp(): void
    {
        parent::setUp();
        $this->setUpNonceStore();
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key, $private);
        $this->publicKey = openssl_pkey_get_details($key)['key'];
        $this->keyPath = tempnam(sys_get_temp_dir(), 'synthetic-integration-');
        file_put_contents($this->keyPath, $private);
        chmod($this->keyPath, 0600);
        config(['delegated-access' => [
            'enabled' => true, 'writes_enabled' => true, 'writes_applications' => ['example-app'],
            'issuer' => 'https://identity.example.test', 'key_id' => null, 'private_key_path' => null,
            'keys_environment' => 'example-app|integration-v1|'.$this->keyPath,
            'applications' => ['example-app' => ['endpoint' => 'https://app.example.test/access', 'contract_version' => 3]],
        ]]);
        $this->actor = User::factory()->create(['user_role' => 'user']);
        $this->client = PassportClient::create(['id' => (string) Str::uuid(), 'name' => 'Example Client', 'secret' => 'synthetic-secret', 'grant_types' => ['authorization_code'], 'redirect_uris' => ['https://app.example.test/callback'], 'revoked' => false]);
        $application = RegisteredApplication::create(['key' => 'example-app', 'name' => 'Example Application', 'launch_url' => 'https://app.example.test', 'enabled' => true]);
        $this->delegate($this->actor, 'access-manage:example-app');
        $application->clients()->attach($this->client->id);
        DB::table('oauth_client_grants')->insert(['oauth_client_id' => $this->client->id, 'subject' => $this->actor->id, 'created_at' => now(), 'updated_at' => now()]);
        $this->request = Request::create('/synthetic-delegated-ui', 'POST');
        $this->request->setUserResolver(fn (): User => $this->actor);
        $this->request->setLaravelSession(app('session.store'));
        $this->request->session()->put(EnsureCredentialVersion::SESSION_KEY, 0);
        RequireRecentPasskeyAuthentication::recordCredentialVerification($this->request);
        Schema::create('reference_access_accounts', function ($table): void {
            $table->string('subject')->primary();
            $table->boolean('active');
            $table->boolean('application_admin');
            $table->text('managed_workspaces');
            $table->text('workspaces');
            $table->string('revision');
        });
        Schema::create('reference_access_audit', function ($table): void {
            $table->string('correlation');
            $table->id();
            $table->string('actor');
            $table->string('target');
            $table->string('application');
            $table->string('revision');
        });
        $this->account((string) $this->actor->id, false, ['workspace-a']);
        $this->account('target-a', false, [], [['id' => 'workspace-a', 'role' => 'reader']]);
        $this->account('target-b', false, [], [['id' => 'workspace-b', 'role' => 'reader']]);
        $this->fakeAdapter();
    }

    protected function tearDown(): void
    {
        $this->tearDownNonceStore();
        @unlink($this->keyPath);
        parent::tearDown();
    }

    public function test_app_scoped_actor_can_discover_read_update_and_audit_without_provider_admin(): void
    {
        $transport = app(DelegatedAccessTransport::class);
        $workspaces = $transport->send($this->request, 'example-app', ['operation' => 'workspaces']);
        $this->assertSame([['id' => 'workspace-a', 'label' => 'workspace-a']], $workspaces['workspaces']);
        $subjects = $transport->send($this->request, 'example-app', ['operation' => 'subjects', 'limit' => 1]);
        $this->assertCount(1, $subjects['subjects']);
        $this->assertNotNull($subjects['next_cursor']);
        $read = $transport->send($this->request, 'example-app', ['operation' => 'read', 'subject' => 'target-a']);
        $this->assertFalse($read['allowed_edits']['application_admin']);
        $update = $this->update($read['revision']);
        $saved = $transport->send($this->request, 'example-app', $update);
        $this->assertNotSame($read['revision'], $saved['revision']);
        $this->assertSame('editor', $saved['access']['workspaces'][0]['role']);
        $this->assertDatabaseHas('reference_access_audit', ['actor' => (string) $this->actor->id, 'target' => 'target-a', 'revision' => $saved['revision']]);
        $this->refused(fn () => $transport->send($this->request, 'example-app', $update), 'revision_conflict', 409);
        $this->assertDatabaseCount('reference_access_audit', 1);
        $providerRecords = AuthAuditLog::where('event', 'like', 'delegated_access_update_%')->orderBy('id')->get();
        $this->assertSame(['attempt', 'succeeded', 'attempt', 'revision_conflict'], $providerRecords->map(fn ($row) => $row->metadata['outcome'])->all());
        $this->assertSame(DB::table('reference_access_audit')->value('correlation'), $providerRecords[0]->metadata['correlation']);
        $this->assertSame($providerRecords[0]->metadata['correlation'], $providerRecords[1]->metadata['correlation']);
        $this->assertNotSame($providerRecords[0]->metadata['correlation'], $providerRecords[2]->metadata['correlation']);
        $this->assertSame(['actor', 'application', 'target', 'operation', 'outcome', 'correlation', 'operation_id'], array_keys($providerRecords[0]->metadata));
        $this->assertSame($this->actor->id, $providerRecords[0]->acting_user_id);
        $unprovisioned = $transport->send($this->request, 'example-app', ['operation' => 'read', 'subject' => 'unknown-subject']);
        $this->assertFalse($unprovisioned['provisioned']);
        $this->assertNull($unprovisioned['revision']);
    }

    public function test_the_actor_assertion_names_the_actor_by_subject_not_row_id(): void
    {
        $subject = '01JSYNTHETICACTORAAAAAAAAA';
        $actor = $this->delegate(User::factory()->create(['user_role' => 'user', 'subject' => $subject]), 'access-manage:example-app');
        DB::table('oauth_client_grants')->insert(['oauth_client_id' => $this->client->id, 'subject' => $actor->id, 'created_at' => now(), 'updated_at' => now()]);
        $this->account($subject, false, ['workspace-a']);
        $request = Request::create('/synthetic-delegated-ui', 'POST');
        $request->setUserResolver(fn (): User => $actor);
        $request->setLaravelSession(app('session.store'));
        $request->session()->put(EnsureCredentialVersion::SESSION_KEY, 0);
        RequireRecentPasskeyAuthentication::recordCredentialVerification($request);
        $transport = app(DelegatedAccessTransport::class);

        $read = $transport->send($request, 'example-app', ['operation' => 'read', 'subject' => 'target-a']);
        $saved = $transport->send($request, 'example-app', $this->update($read['revision']));

        // The reference application found the actor only because the assertion carried the subject.
        $this->assertDatabaseHas('reference_access_audit', ['actor' => $subject, 'target' => 'target-a', 'revision' => $saved['revision']]);
    }

    public function test_consumer_rejects_cross_workspace_and_provider_only_authority_and_bound_cursors(): void
    {
        $transport = app(DelegatedAccessTransport::class);
        $this->refused(fn () => $transport->send($this->request, 'example-app', ['operation' => 'read', 'subject' => 'target-b']), 'not_authorized', 404);
        $bad = $this->update('revision-initial');
        $bad['access']['workspaces'][0]['id'] = 'workspace-b';
        $this->refused(fn () => $transport->send($this->request, 'example-app', $bad), 'not_authorized', 403);
        $this->assertDatabaseCount('reference_access_audit', 0);
        $page = $transport->send($this->request, 'example-app', ['operation' => 'subjects', 'limit' => 1]);
        $this->refused(fn () => $transport->send($this->request, 'example-app', ['operation' => 'workspaces', 'cursor' => $page['next_cursor']]), 'invalid_request', 422);
        $this->actor->update(['user_role' => 'admin']);
        DB::table('reference_access_accounts')->where('subject', $this->actor->id)->update(['managed_workspaces' => '[]']);
        $this->refused(fn () => $transport->send($this->request, 'example-app', ['operation' => 'capabilities']), 'not_authorized', 403);
    }

    public function test_consumer_rechecks_actor_activity_and_preserves_last_administrator(): void
    {
        $transport = app(DelegatedAccessTransport::class);
        DB::table('reference_access_accounts')->where('subject', $this->actor->id)->update(['active' => false]);
        $this->refused(fn () => $transport->send($this->request, 'example-app', ['operation' => 'read', 'subject' => 'target-a']), 'not_authorized', 403);
        DB::table('reference_access_accounts')->where('subject', $this->actor->id)->update(['active' => true, 'application_admin' => true]);
        $demote = $this->update('revision-initial');
        $demote['subject'] = (string) $this->actor->id;
        $this->refused(fn () => $transport->send($this->request, 'example-app', $demote), 'invalid_request', 422);
        $this->assertDatabaseCount('reference_access_audit', 0);
    }

    public function test_provider_requires_fresh_session_current_grant_and_recent_actor_bound_confirmation(): void
    {
        Http::swap(new Factory);
        Http::fake();
        $transport = app(DelegatedAccessTransport::class);
        $this->request->session()->put(RequireRecentPasskeyAuthentication::SESSION_KEY, ['user_id' => 'someone-else', 'authenticated_at' => time()]);
        $this->refused(fn () => $transport->send($this->request, 'example-app', $this->update('revision-initial')), 'recent_confirmation_required', 403);
        $this->request->session()->put(RequireRecentPasskeyAuthentication::SESSION_KEY, ['user_id' => (string) $this->actor->id, 'authenticated_at' => time() - FreshSignIn::seconds() - 1]);
        $this->refused(fn () => $transport->send($this->request, 'example-app', $this->update('revision-initial')), 'recent_confirmation_required', 403);
        $this->actor->forceFill(['credential_version' => 1])->save();
        $this->refused(fn () => $transport->send($this->request, 'example-app', ['operation' => 'read', 'subject' => 'target-a']), 'not_authenticated', 401);
        $this->request->session()->put(EnsureCredentialVersion::SESSION_KEY, 1);
        $this->client->update(['revoked' => true]);
        $this->refused(fn () => $transport->send($this->request, 'example-app', ['operation' => 'capabilities']), 'not_authorized', 403);
        Http::assertNothingSent();
    }

    /** The transport refuses a write signed with the shared key even if the permission check were to allow it. */
    public function test_a_write_is_never_signed_with_the_shared_key(): void
    {
        Http::swap(new Factory);
        Http::fake();
        config(['delegated-access.key_id' => 'shared-v1', 'delegated-access.private_key_path' => $this->keyPath, 'delegated-access.keys_environment' => null]);
        $this->app->instance(DelegatedAccessPermissions::class, new class(app(ApplicationAccessLists::class)) extends DelegatedAccessPermissions
        {
            public function writesEnabled(string $application): bool
            {
                return true;
            }
        });
        $this->request->session()->put(RequireRecentPasskeyAuthentication::SESSION_KEY, ['user_id' => (string) $this->actor->id, 'authenticated_at' => time()]);
        $transport = app(DelegatedAccessTransport::class);

        $this->refused(fn () => $transport->send($this->request, 'example-app', $this->update('revision-initial')), 'not_authorized', 403);
        Http::assertNothingSent();
        // Reads still use the shared key while the application has none of its own.
        $this->refused(fn () => $transport->send($this->request, 'example-app', ['operation' => 'capabilities']), 'invalid_response', 503);
        Http::assertSentCount(1);
    }

    public function test_timeouts_and_malformed_success_never_retry_or_claim_a_write_succeeded(): void
    {
        $transport = app(DelegatedAccessTransport::class);
        Http::swap(new Factory);
        Http::fake(fn () => throw new ConnectionException('synthetic timeout'));
        // Uncertain: the receipt is asked for once (and fails too), and the write is never resent.
        $this->refused(fn () => $transport->send($this->request, 'example-app', $this->update('revision-initial')), DelegatedAccessTransport::STILL_UNKNOWN, 503);
        Http::swap(new Factory);
        Http::fake(['*' => Http::response(['success' => true], 200)]);
        $this->refused(fn () => $transport->send($this->request, 'example-app', $this->update('revision-initial')), DelegatedAccessTransport::STILL_UNKNOWN, 503);
        $this->assertSame(['update', 'receipt'], Http::recorded()->map(fn (array $pair): string => $pair[0]['operation'])->values()->all());
        Http::swap(new Factory);
        Http::fake(['*' => Http::response('', 302, ['Location' => 'https://untrusted.example.test'])]);
        $this->refused(fn () => $transport->send($this->request, 'example-app', ['operation' => 'capabilities']), 'unavailable', 503);
        Http::assertSentCount(1);
        Http::swap(new Factory);
        Http::fake(['*' => Http::response(str_repeat('x', 262145), 200)]);
        $this->refused(fn () => $transport->send($this->request, 'example-app', ['operation' => 'capabilities']), 'invalid_response', 503);
    }

    public function test_state_must_echo_the_requested_subject(): void
    {
        $transport = app(DelegatedAccessTransport::class);
        foreach (['read', 'update'] as $operation) {
            Http::swap(new Factory);
            Http::fake(['*' => Http::response(['contract_version' => 3, 'application' => 'example-app', 'operation' => $operation,
                'subject' => 'wrong-subject', 'provisioned' => false, 'revision' => null, 'access' => null,
                'allowed_edits' => ['application_admin' => false, 'workspaces' => false, 'provision' => false, 'remove' => false]], 200)]);
            $input = $operation === 'update' ? $this->update('revision-initial') : ['operation' => 'read', 'subject' => 'target-a'];
            $this->refused(fn () => $transport->send($this->request, 'example-app', $input), $operation === 'update' ? DelegatedAccessTransport::STILL_UNKNOWN : 'invalid_response', 503);
        }
    }

    public function test_disabled_and_invalid_requests_fail_before_transport(): void
    {
        Http::swap(new Factory);
        Http::fake();
        $transport = app(DelegatedAccessTransport::class);
        foreach ([['operation' => 'capabilities', 'actor' => 'another-subject'], ['operation' => 'subjects', 'limit' => 51],
            ['operation' => 'read', 'subject' => str_repeat('x', 192)]] as $input) {
            $this->refused(fn () => $transport->send($this->request, 'example-app', $input), 'invalid_request', 422);
        }
        config(['delegated-access.enabled' => false]);
        $this->refused(fn () => $transport->send($this->request, 'example-app', ['operation' => 'capabilities']), 'integration_disabled', 503);
        Http::assertNothingSent();
    }

    public function test_a_malformed_application_map_refuses_every_call_before_anything_is_sent(): void
    {
        Http::swap(new Factory);
        Http::fake();
        Exceptions::fake();
        $transport = app(DelegatedAccessTransport::class);
        // The first entry is valid and matches the configured application; it is not partly honoured.
        config(['delegated-access.applications' => [],
            'delegated-access.applications_environment' => 'example-app|https://app.example.test/access|3,other-app|https://app.example.test/access|7']);
        // The refusal comes first: even input the contract would reject as invalid_request is refused as configuration.
        foreach ([['operation' => 'capabilities'], ['operation' => 'read', 'subject' => 'target-a'], $this->update('revision-a'),
            ['operation' => 'subjects', 'limit' => 51]] as $input) {
            $this->refused(fn () => $transport->send($this->request, 'example-app', $input), 'invalid_configuration', 503);
        }
        Exceptions::assertReportedCount(1);
        Http::assertNothingSent();
        $this->assertSame(0, AuthAuditLog::query()->where('event', 'like', 'delegated_access_%')->count());
        Exceptions::assertReportedCount(1);

        // A disabled integration is refused as disabled, without resolving the map.
        config(['delegated-access.enabled' => false]);
        $this->refused(fn () => $transport->send($this->request, 'example-app', ['operation' => 'capabilities']), 'integration_disabled', 503);
    }

    /**
     * On a host without allow_url_fopen Guzzle serves the exchange with curl. Its options must reach
     * the network there: a refused option failed every delegated call as `unavailable`.
     */
    public function test_the_request_options_are_accepted_by_guzzles_curl_handler(): void
    {
        if (! function_exists('curl_init')) {
            $this->markTestSkipped('The curl extension is not loaded.');
        }
        $client = new Client(['handler' => HandlerStack::create(new CurlHandler)]);

        try {
            $client->post('http://127.0.0.1:1/application-access', DelegatedAccessTransport::requestOptions() + ['connect_timeout' => 1, 'http_errors' => false]);
            $this->fail('Nothing listens on port 1.');
        } catch (ConnectException) {
            // Reached the network: the handler accepted every option.
            $this->addToAssertionCount(1);
        }
    }

    public function test_response_size_bound_is_enforced_before_the_body_is_read_under_either_handler(): void
    {
        $transport = app(DelegatedAccessTransport::class);
        Http::swap(new Factory);
        $captured = null;
        Http::fake(function ($request, array $options) use (&$captured) {
            $captured = $options;

            return Http::response(['contract_version' => 3, 'application' => 'example-app', 'operation' => 'capabilities',
                'controls' => ['application_admin' => true, 'workspace_roles' => [['id' => 'reader', 'label' => 'Reader']], 'provisioning' => false]]);
        });
        $transport->send($this->request, 'example-app', ['operation' => 'capabilities']);
        // No handler-specific option: the stream handler rejects every curl option, and current
        // Guzzle's curl handler rejects CURLOPT_MAXFILESIZE, so either would fail every exchange.
        $this->assertArrayNotHasKey('curl', $captured);
        $progress = $captured['progress'];
        $progress(DelegatedContract::MAX_RESPONSE_BYTES, DelegatedContract::MAX_RESPONSE_BYTES);
        $progress(0, DelegatedContract::MAX_RESPONSE_BYTES);
        foreach ([[DelegatedContract::MAX_RESPONSE_BYTES + 1, 0], [0, DelegatedContract::MAX_RESPONSE_BYTES + 1]] as [$expected, $received]) {
            try {
                $progress($expected, $received);
                $this->fail('A transfer past the contract bound must be aborted.');
            } catch (\RuntimeException) {
                $this->addToAssertionCount(1);
            }
        }
        $onHeaders = $captured['on_headers'];
        $onHeaders(new Response(200, ['Content-Length' => (string) DelegatedContract::MAX_RESPONSE_BYTES]));
        $onHeaders(new Response(200, ['Transfer-Encoding' => 'chunked']));
        foreach ([(string) (DelegatedContract::MAX_RESPONSE_BYTES + 1), 'not-a-number'] as $declared) {
            try {
                $onHeaders(new Response(200, ['Content-Length' => $declared]));
                $this->fail('A declared oversize body must be refused before it is read.');
            } catch (\RuntimeException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function test_the_selected_http_handler_accepts_the_transport_options(): void
    {
        // Http::fake replaces Guzzle's handler, so only an unfaked send shows that the handler
        // Guzzle selects for a streamed request accepts these options. A closed local port makes
        // the attempt fail as a connection failure; a rejected option never reaches the network.
        config(['delegated-access.applications.example-app.endpoint' => 'https://127.0.0.1:1/access']);
        $events = app('events');
        Http::swap(new Factory($events));
        $failures = 0;
        $events->listen(ConnectionFailed::class, function () use (&$failures): void {
            $failures++;
        });
        $this->refused(fn () => app(DelegatedAccessTransport::class)->send($this->request, 'example-app', ['operation' => 'capabilities']), 'unavailable', 503);
        $this->assertSame(1, $failures, 'The request must reach a connection attempt rather than be rejected by the HTTP handler.');
    }

    public function test_slow_response_cannot_extend_absolute_deadline_and_is_closed(): void
    {
        foreach (['read', 'update'] as $operation) {
            $clock = new class extends TransportClock
            {
                public float $elapsed = 0;

                public function now(): float
                {
                    return $this->elapsed;
                }
            };
            $this->app->instance(TransportClock::class, $clock);
            $closed = false;
            $body = Utils::streamFor(json_encode(['contract_version' => 3, 'application' => 'example-app', 'operation' => $operation,
                'subject' => 'target-a', 'provisioned' => false, 'revision' => null, 'access' => null,
                'allowed_edits' => ['application_admin' => false, 'workspaces' => false, 'provision' => false, 'remove' => false]], JSON_THROW_ON_ERROR));
            $stream = FnStream::decorate($body, [
                'read' => function (int $length) use ($body, $clock): string {
                    $clock->elapsed = 11;

                    return $body->read($length);
                },
                'close' => function () use (&$closed, $body): void {
                    $closed = true;
                    $body->close();
                },
            ]);
            Http::swap(new Factory);
            Http::fake(fn () => Http::response($stream));
            $input = $operation === 'update' ? $this->update('revision-initial') : ['operation' => 'read', 'subject' => 'target-a'];
            $this->refused(fn () => app(DelegatedAccessTransport::class)->send($this->request, 'example-app', $input),
                $operation === 'update' ? DelegatedAccessTransport::STILL_UNKNOWN : 'invalid_response', 503);
            $this->assertTrue($closed);
        }
    }

    public function test_provider_issuer_trailing_slash_uses_canonical_signed_value(): void
    {
        config(['delegated-access.issuer' => 'https://identity.example.test/']);
        $this->fakeAdapter();
        $result = app(DelegatedAccessTransport::class)->send($this->request, 'example-app', ['operation' => 'capabilities']);
        $this->assertSame('capabilities', $result['operation']);
    }

    public function test_embedded_delegation_signs_the_exact_configured_provider_mount_issuer(): void
    {
        config(['auth-manager-embedded.enabled' => true, 'auth-manager-embedded.prefix' => 'accounts/identity',
            'delegated-access.issuer' => 'https://identity.example.test/accounts/identity/']);
        $this->fakeAdapter('https://identity.example.test/accounts/identity');

        $result = app(DelegatedAccessTransport::class)->send($this->request, 'example-app', ['operation' => 'capabilities']);
        $this->assertSame('capabilities', $result['operation']);
        // The shared verifier accepted the signed issuer including its exact mount,
        // rather than reducing it to an origin or accepting another mount's subject.
        $this->assertCount(1, Http::recorded());
    }

    public function test_delegation_rejects_issuer_paths_outside_the_current_mount_before_transmission(): void
    {
        foreach ([false, true] as $embedded) {
            config(['auth-manager-embedded.enabled' => $embedded, 'auth-manager-embedded.prefix' => 'auth']);
            foreach (['https://identity.example.test/other', 'https://identity.example.test/auth/child'] as $issuer) {
                config(['delegated-access.issuer' => $issuer]);
                $this->refused(fn () => app(DelegatedAccessTransport::class)->send($this->request, 'example-app', ['operation' => 'capabilities']), 'invalid_configuration', 503);
            }
        }
        config(['delegated-access.issuer' => 'https://identity.example.test']);
        $this->refused(fn () => app(DelegatedAccessTransport::class)->send($this->request, 'example-app', ['operation' => 'capabilities']), 'invalid_configuration', 503);
        Http::assertNothingSent();
    }

    public function test_provider_audit_failure_blocks_transmission_or_preserves_unknown_outcome(): void
    {
        $this->fakeAdapter();
        $phase = 'attempt';
        Event::listen('eloquent.creating: '.AuthAuditLog::class, function (AuthAuditLog $record) use (&$phase): void {
            if ($record->event === 'delegated_access_update_'.$phase) {
                throw new \RuntimeException('synthetic audit failure');
            }
        });
        $transport = app(DelegatedAccessTransport::class);
        $this->refused(fn () => $transport->send($this->request, 'example-app', $this->update('revision-initial')), 'audit_unavailable', 503);
        Http::assertNothingSent();
        $this->assertDatabaseCount('reference_access_audit', 0);
        $phase = 'result';
        $this->refused(fn () => $transport->send($this->request, 'example-app', $this->update('revision-initial')), 'unknown_outcome', 503);
        $this->assertDatabaseCount('reference_access_audit', 1);
        $this->assertDatabaseHas('auth_audit_log', ['event' => 'delegated_access_update_attempt', 'acting_user_id' => $this->actor->id]);
        $this->assertDatabaseMissing('auth_audit_log', ['event' => 'delegated_access_update_result']);
    }

    public function test_caller_transaction_cannot_erase_provider_audit_after_remote_write(): void
    {
        $this->fakeAdapter();
        DB::beginTransaction();
        try {
            $this->refused(fn () => app(DelegatedAccessTransport::class)->send($this->request, 'example-app', $this->update('revision-initial')), 'audit_unavailable', 503);
            Http::assertNothingSent();
        } finally {
            DB::rollBack();
        }
        $this->assertDatabaseCount('reference_access_audit', 0);
        $this->assertDatabaseMissing('auth_audit_log', ['event' => 'delegated_access_update_attempt']);
    }

    private function fakeAdapter(string $issuer = 'https://identity.example.test'): void
    {
        $adapter = new ReferenceAccessAdapter(new ActorAssertionVerifier($issuer, 'https://app.example.test/access', 'example-app', ['integration-v1' => $this->publicKey], $this->nonceStore()));
        Http::swap(new Factory);
        Http::fake(function (ClientRequest $request) use ($adapter) {
            $token = substr($request->header('Authorization')[0], 7);
            $result = $adapter->handle($token, $request->method(), $request->body());

            return Http::response($result['body'], $result['status']);
        });
    }

    private function account(string $subject, bool $admin, array $managed = [], array $workspaces = []): void
    {
        DB::table('reference_access_accounts')->insert(['subject' => $subject, 'active' => true, 'application_admin' => $admin, 'managed_workspaces' => json_encode($managed), 'workspaces' => json_encode($workspaces), 'revision' => 'revision-initial']);
    }

    private function update(string $revision): array
    {
        return ['operation' => 'update', 'subject' => 'target-a', 'expected_revision' => $revision,
            'access' => ['application_admin' => false, 'workspaces' => [['id' => 'workspace-a', 'role' => 'editor']]], 'operation_id' => DelegatedContract::operationId()];
    }

    private function refused(callable $action, string $outcome, int $status): void
    {
        try {
            $action();
            $this->fail('Expected delegated refusal.');
        } catch (DelegatedAccessException $exception) {
            $this->assertSame($outcome, $exception->outcome);
            $this->assertSame($status, $exception->status);
        }
    }
}
