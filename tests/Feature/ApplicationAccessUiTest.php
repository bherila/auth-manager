<?php

namespace Tests\Feature;

use BWH\Auth\OAuth\DelegatedAccess\DelegatedContract;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Foundation\Testing\RefreshDatabaseState;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Tests\Concerns\DelegatesAdministration;
use Tests\TestCase;

/**
 * The application-access page's general behavior: confirmation, CSRF, failures landing on a GET page,
 * cursors, limits and a malformed map. Version 3 specifics are `ApplicationAccessV3UiTest`'s.
 */
class ApplicationAccessUiTest extends TestCase
{
    use DatabaseMigrations;
    use DelegatesAdministration;

    public function runDatabaseMigrations(): void
    {
        // Real transport writes require independently committed audit records.
        $this->refreshTestDatabase();
        $this->beforeApplicationDestroyed(function (): void {
            RefreshDatabaseState::$migrated = false;
        });
    }

    private string $keyPath;

    private User $actor;

    private int $remoteStatus = 200;

    private int $updateStatus = 200;

    private bool $provisioned = true;

    private bool $editable = true;

    private array $memberships = [['id' => 'workspace-current', 'role' => 'reader', 'editable' => true]];

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        $key = openssl_pkey_new(['private_key_bits' => 2048]);
        openssl_pkey_export($key, $private);
        $this->keyPath = tempnam(sys_get_temp_dir(), 'synthetic-access-ui-');
        file_put_contents($this->keyPath, $private);
        chmod($this->keyPath, 0600);
        config(['application-registry.launch_enabled' => true, 'delegated-access' => [
            'enabled' => true, 'writes_enabled' => true, 'writes_applications' => ['example-app'], 'issuer' => 'https://identity.example.test',
            'key_id' => null, 'private_key_path' => null, 'keys_environment' => 'example-app|example-v1|'.$this->keyPath,
            'applications' => ['example-app' => ['endpoint' => 'https://app.example.test/access', 'contract_version' => 3]],
        ]]);
        $this->actor = User::factory()->create(['user_role' => 'user', 'password' => Hash::make('current-password-example')]);
        $client = PassportClient::create(['id' => (string) Str::uuid(), 'name' => 'Example Client',
            'secret' => 'example-secret', 'grant_types' => ['authorization_code'],
            'redirect_uris' => ['https://app.example.test/callback'], 'revoked' => false]);
        $application = RegisteredApplication::create(['key' => 'example-app', 'name' => 'Example Application',
            'launch_url' => 'https://app.example.test', 'enabled' => true]);
        $this->delegate($this->actor, 'access-manage:example-app,access-directory:example-app');
        $application->clients()->attach($client->id);
        DB::table('oauth_client_grants')->insert(['oauth_client_id' => $client->id, 'subject' => $this->actor->id,
            'created_at' => now(), 'updated_at' => now()]);
        Http::preventStrayRequests();
        Http::fake(function ($request) {
            $operation = $request['operation'];
            if ($this->remoteStatus !== 200 || ($operation === 'update' && $this->updateStatus !== 200)) {
                return Http::response([], $this->remoteStatus !== 200 ? $this->remoteStatus : $this->updateStatus);
            }
            $data = match ($operation) {
                'capabilities' => ['controls' => ['application_admin' => true, 'workspace_roles' => [
                    ['id' => 'reader', 'label' => 'Reader'], ['id' => 'editor', 'label' => 'Editor'],
                ], 'provisioning' => false]],
                // No receipt is kept here: an uncertain write stays unknown.
                'receipt' => ['operation_id' => $request['operation_id'], 'status' => 'unknown'],
                'subjects' => ['subjects' => [['subject' => 'subject-example', 'label' => '<script>Example</script>']], 'next_cursor' => 'next-subjects'],
                'workspaces' => ['workspaces' => [['id' => 'workspace-new', 'label' => 'Example Workspace']], 'next_cursor' => 'next-workspaces'],
                default => ['subject' => $request['subject'], 'provisioned' => $this->provisioned,
                    'revision' => $this->provisioned ? 'revision-example' : null,
                    'access' => $this->provisioned ? ['application_admin' => false,
                        'workspaces' => $this->memberships] : null,
                    'allowed_edits' => ['application_admin' => $this->provisioned && $this->editable,
                        'workspaces' => $this->provisioned && $this->editable, 'provision' => false, 'remove' => false]],
            };

            return Http::response(['contract_version' => 3, 'application' => 'example-app', 'operation' => $operation, ...$data]);
        });
        $this->actingAs($this->actor)->withSession([EnsureCredentialVersion::SESSION_KEY => 0]);
    }

    protected function tearDown(): void
    {
        @unlink($this->keyPath);
        parent::tearDown();
    }

    public function test_application_admin_ui_does_not_require_provider_admin_and_escapes_labels(): void
    {
        $this->get('/applications/manage')->assertOk()->assertSee('Example Application');
        $this->get('/applications/example-app/access')->assertOk()->assertHeader('Cache-Control', 'no-store, private')
            ->assertSee('&lt;script&gt;Example&lt;/script&gt;', false)->assertDontSee('<script>Example</script>', false);
        $this->browse(['subject' => 'subject-example'])
            ->assertOk()->assertSee('Current access')->assertSee('workspace-current')->assertSee('Save access');
    }

    public function test_provider_admin_does_not_bypass_application_denial(): void
    {
        $this->actor->update(['user_role' => 'admin']);
        $this->remoteStatus = 403;
        $this->get('/applications/example-app/access')->assertForbidden()
            ->assertSee('has not authorized')->assertDontSee('Save access');
    }

    public function test_unprovisioned_and_readonly_states_offer_no_mutation_controls(): void
    {
        $this->provisioned = false;
        $this->browse(['subject' => 'subject-example'])
            ->assertOk()->assertSee('not been provisioned')->assertDontSee('Save access');
        $this->provisioned = true;
        $this->editable = false;
        $this->browse(['subject' => 'subject-example'])
            ->assertOk()->assertSee('read-only')->assertDontSee('Save access');
    }

    public function test_update_requires_confirmation_and_sends_revision_and_selected_memberships(): void
    {
        $unconfirmed = $this->post('/applications/example-app/access/update', $this->update())->assertRedirect();
        $this->assertSame('/applications/example-app/access?subject=subject-example', parse_url($unconfirmed->headers->get('Location'), PHP_URL_PATH).'?'.parse_url($unconfirmed->headers->get('Location'), PHP_URL_QUERY));
        $this->get($unconfirmed->headers->get('Location'))->assertOk()->assertSee('Sign in again to change access')->assertDontSee('confirmed the access update');
        $this->assertCount(0, Http::recorded(fn ($request) => $request['operation'] === 'update'));
        $this->confirm();
        $saved = $this->post('/applications/example-app/access/update', $this->update())->assertRedirect();
        $this->get($saved->headers->get('Location'))->assertOk()->assertSee('application confirmed the access update');
        Http::assertSent(fn ($request) => $request['operation'] === 'update'
            && $request['expected_revision'] === 'revision-example'
            && $request['subject'] === 'subject-example'
            && $request['access'] === ['application_admin' => false,
                'workspaces' => [['id' => 'workspace-new', 'role' => 'editor']]]);
    }

    public function test_conflict_and_unknown_outcomes_land_on_a_get_page_without_success_or_retried_writes(): void
    {
        $this->confirm();
        $this->updateStatus = 409;
        $conflict = $this->post('/applications/example-app/access/update', $this->update())->assertRedirect();
        $this->assertStringEndsWith('/applications/example-app/access?subject=subject-example', $conflict->headers->get('Location'));
        $this->get($conflict->headers->get('Location'))->assertOk()->assertSee('Access changed')
            ->assertSee('Current access')->assertDontSee('confirmed the access update');
        $this->updateStatus = 503;
        $unknown = $this->post('/applications/example-app/access/update', $this->update())->assertRedirect();
        $page = $this->get($unknown->headers->get('Location'))->assertOk()->assertSee('The change may still complete')
            ->assertDontSee('confirmed the access update')->assertHeader('Cache-Control', 'no-store, private');
        // The failure notice is a one-time flash, so a refresh of the GET page shows neither the
        // stale notice nor a success, and never resubmits the write.
        $this->get($unknown->headers->get('Location'))->assertOk()->assertDontSee('The change may still complete');
        $this->assertCount(2, Http::recorded(fn ($request) => $request['operation'] === 'update'));
        // Read failures on the GET page itself still render the error page directly: refreshing a GET is harmless.
        $this->remoteStatus = 503;
        $this->get('/applications/example-app/access')->assertStatus(503)->assertSee('unavailable');
    }

    /**
     * Without a recent sign-in the page offers Sign in again, back to this same page, and disables
     * its writes; a write sent anyway is refused before it reaches the application. There is no
     * password form any more.
     */
    public function test_a_stale_sign_in_offers_sign_in_again_and_disables_writes(): void
    {
        $page = $this->browse(['subject' => 'subject-example'])->assertOk()
            ->assertSee('data-test="sign-in-again-bar"', false)
            ->assertSee('Sign in again to change access to Example Application')
            ->assertDontSee('name="password"', false);
        $html = $this->mainContent($page);
        $this->assertMatchesRegularExpression('~<button[^>]*"\s+disabled>Save access</button>~', $html);
        preg_match('~href="([^"]*/sign-in-again\?[^"]*)"~', $html, $link);
        parse_str((string) parse_url(html_entity_decode($link[1] ?? ''), PHP_URL_QUERY), $query);
        $this->assertSame('app_access', $query['purpose'] ?? null);
        $this->assertSame('/applications/example-app/access?subject=subject-example', $query['return'] ?? null);

        $refused = $this->post('/applications/example-app/access/update', $this->update())->assertRedirect()
            ->assertSessionHas('access_failure', 'Changing application access needs a recent sign-in. Sign in again to continue.');
        $this->get($refused->headers->get('Location'))->assertOk()->assertSee('data-test="sign-in-again-bar"', false);
        $this->assertCount(0, Http::recorded(fn ($request) => $request['operation'] === 'update'));
        $this->post('/applications/example-app/access/confirm', ['password' => 'current-password-example'])->assertNotFound();

        $this->confirm();
        $fresh = $this->browse(['subject' => 'subject-example'])->assertOk()->assertDontSee('data-test="sign-in-again-bar"', false);
        $this->assertDoesNotMatchRegularExpression('~<button[^>]*"\s+disabled>Save access</button>~', $this->mainContent($fresh));
    }

    /** A fresh upstream sign-in counts for access lists, as it does for administration; an old one does not. */
    public function test_a_fresh_upstream_sign_in_counts_for_access_writes(): void
    {
        $context = fn (int $at): array => [AuthenticationContext::SESSION_KEY => ['user_id' => (string) $this->actor->id,
            'auth_time' => $at, 'amr' => [AuthenticationContext::AMR_FEDERATED], 'acr' => 'single', 'presentation' => 'example-presentation']];
        $this->withSession($context(now()->subSeconds(FreshSignIn::seconds() + 1)->getTimestamp()));
        $this->post('/applications/example-app/access/update', $this->update())->assertRedirect()->assertSessionHas('access_failure');
        $this->withSession($context(now()->getTimestamp()));
        $this->post('/applications/example-app/access/update', $this->update())->assertRedirect()->assertSessionHas('access_updated', true);
    }

    public function test_access_update_is_csrf_protected(): void
    {
        $this->app['env'] = 'production';
        $this->post('/applications/example-app/access/update', $this->update())->assertStatus(419);
        Http::assertNothingSent();
    }

    public function test_browse_cursors_are_forwarded_and_disabled_registry_has_no_management_directory(): void
    {
        $this->browse(['subject_cursor' => 'next-subjects', 'workspace_cursor' => 'next-workspaces'])
            ->assertOk();
        Http::assertSent(fn ($request) => $request['operation'] === 'subjects' && $request['cursor'] === 'next-subjects');
        Http::assertSent(fn ($request) => $request['operation'] === 'workspaces' && $request['cursor'] === 'next-workspaces');
        config(['application-registry.launch_enabled' => false]);
        $this->get('/applications/manage')->assertNotFound();
    }

    /** A recent sign-in, which application access writes need (docs/account-security.md#signing-in-again). */
    private function confirm(): void
    {
        $this->withSession([RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $this->actor->id, 'authenticated_at' => now()->getTimestamp()]]);
    }

    public function test_membership_limit_hides_add_and_rejects_combined_overflow_before_transport(): void
    {
        $this->memberships = array_map(fn (int $index): array => ['id' => 'workspace-'.$index, 'role' => 'reader', 'editable' => true], range(1, 100));
        $this->browse(['subject' => 'subject-example'])->assertOk()
            ->assertDontSee('name="new_workspace"', false)->assertSee('Remove and save a workspace membership');
        $this->confirm();
        $posted = array_map(fn (array $membership): array => ['id' => $membership['id'], 'role' => $membership['role']], $this->memberships);
        $this->post('/applications/example-app/access/update', [...$this->update(), 'workspaces' => $posted])
            ->assertRedirect()->assertSessionHasErrors('new_workspace');
        $this->assertCount(0, Http::recorded(fn ($request) => $request['operation'] === 'update'));
        $replacement = $posted;
        $replacement[0]['role'] = '';
        $this->post('/applications/example-app/access/update', [...$this->update(), 'workspaces' => $replacement])
            ->assertRedirect()->assertSessionHas('access_updated', true);
        Http::assertSent(fn ($request) => $request['operation'] === 'update' && count($request['access']['workspaces']) === 100);
    }

    public function test_a_malformed_application_map_shows_the_unavailable_state_and_sends_nothing(): void
    {
        Exceptions::fake();
        config(['delegated-access.applications' => [],
            'delegated-access.applications_environment' => 'example-app|https://app.example.test/access|3,example-app|https://app.example.test/access|3']);
        $manage = $this->get('/applications/manage')->assertOk()
            ->assertSee('No application access integrations are available');
        $this->assertStringNotContainsString('Example Application', $this->mainContent($manage));
        $this->get('/applications/example-app/access')->assertStatus(503)->assertSee('unavailable');
        $this->get('/applications/example-app/access?subject=subject-example')->assertStatus(503)->assertSee('unavailable');
        $failure = $this->post('/applications/example-app/access/update', $this->update())->assertRedirect()
            ->assertSessionHas('access_failure', 'Application access is unavailable. Try again later; saved results are not being shown as current.');
        $this->get($failure->headers->get('Location'))->assertStatus(503)->assertSee('unavailable');

        Http::assertNothingSent();
        Exceptions::assertReported(fn (\InvalidArgumentException $exception): bool => str_contains($exception->getMessage(), 'entry 2 repeats an application key'));

        // Sign-in and the rest of the provider are unaffected.
        auth()->logout();
        $this->get('/login')->assertOk();
    }

    private function browse(array $input): TestResponse
    {
        $response = $this->post('/applications/example-app/access/browse', $input)->assertRedirect();

        return $this->get($response->headers->get('Location'));
    }

    private function update(): array
    {
        return ['subject' => 'subject-example', 'expected_revision' => 'revision-example', 'application_admin' => '0',
            'workspaces' => [['id' => 'workspace-current', 'role' => '']],
            'new_workspace' => 'workspace-new', 'new_role' => 'editor', 'operation_id' => DelegatedContract::operationId()];
    }

    /** The page's own content: the shared navigation lists the person's applications on every page. */
    private function mainContent(TestResponse $response): string
    {
        $html = (string) $response->getContent();
        $start = strpos($html, '<main');

        return $start === false ? $html : substr($html, $start, (int) strrpos($html, '</main>') - $start);
    }
}
