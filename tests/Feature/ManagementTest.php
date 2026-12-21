<?php

namespace Tests\Feature;

use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Management\Configuration;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

class ManagementTest extends TestCase
{
    use RefreshDatabase;

    private function federation(): array
    {
        config(['auth-manager.federation.enabled' => true, 'auth-manager.federation.allowed_issuers' => ['https://id.example.test'], 'auth-manager.federation.client_secrets' => ['sample' => 'synthetic']]);

        return ['key' => 'sample', 'domain' => 'EXAMPLE.TEST', 'display_name' => 'Example', 'issuer' => 'https://id.example.test', 'client_id' => 'sample-client', 'client_secret_reference' => 'sample', 'callback_issuer_policy' => 'when_present'];
    }

    public function test_console_preview_needs_explicit_single_use_apply_and_rechecks_deployment_policy(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'plan');
        try {
            $args = $this->federation();
            file_put_contents($file, json_encode($args + ['enabled' => true]));
            $command = ['operation' => 'federation.setup', '--input' => $file];
            $this->assertSame(1, Artisan::call('auth-manager:configure', $command));
            file_put_contents($file, json_encode($args));
            $this->assertSame(0, Artisan::call('auth-manager:configure', $command));
            $plan = json_decode(Artisan::output(), true);
            $this->assertStringNotContainsString('synthetic', json_encode($plan));
            $this->assertDatabaseCount('identity_providers', 0);
            config(['auth-manager.federation.enabled' => false]);
            $this->assertSame(1, Artisan::call('auth-manager:configure', ['--apply' => $plan['preview_id']]));
            $this->assertDatabaseCount('identity_providers', 0);
            config(['auth-manager.federation.enabled' => true]);
            $this->assertSame(0, Artisan::call('auth-manager:configure', $command));
            $id = json_decode(Artisan::output(), true)['preview_id'];
            $this->assertSame(0, Artisan::call('auth-manager:configure', ['--apply' => $id]));
            $this->assertSame(1, Artisan::call('auth-manager:configure', ['--apply' => $id]));
            $this->assertDatabaseHas('sign_in_rules', ['mode' => 'preferred', 'upstream_prompt' => 'confirm']);
            $this->assertDatabaseHas('sign_in_rule_domains', ['domain' => 'example.test']);
            $this->assertDatabaseHas('auth_audit_log', ['event' => 'management_federation_setup', 'auth_method' => 'console']);
            $this->assertDatabaseCount('linked_identities', 0);
        } finally {
            unlink($file);
        }
    }

    public function test_console_client_secret_requires_a_new_private_file(): void
    {
        $dir = sys_get_temp_dir().'/client-'.bin2hex(random_bytes(8));
        mkdir($dir, 0700);
        try {
            file_put_contents($dir.'/input', json_encode(['name' => 'Sample', 'redirect_uri' => 'https://app.example.test/callback']));
            $this->assertSame(0, Artisan::call('auth-manager:configure', ['operation' => 'client.create', '--input' => $dir.'/input']));
            $command = ['--apply' => json_decode(Artisan::output(), true)['preview_id']];
            $this->assertSame(1, Artisan::call('auth-manager:configure', $command));
            $this->assertSame(1, Artisan::call('auth-manager:configure', $command + ['--secret-file' => $dir.'/input']));
            $this->assertDatabaseCount('oauth_clients', 0);
            $this->assertSame(0, Artisan::call('auth-manager:configure', $command + ['--secret-file' => $dir.'/output']));
            $secret = file_get_contents($dir.'/output');
            $this->assertNotEmpty($secret);
            $this->assertSame(0600, fileperms($dir.'/output') & 0777);
            $this->assertStringNotContainsString($secret, Artisan::output());
        } finally {
            foreach (glob($dir.'/*') as $file) {
                unlink($file);
            }
            rmdir($dir);
        }
    }

    public function test_direct_grants_require_a_current_static_client_and_exact_person(): void
    {
        $ops = app(Configuration::class);
        $user = User::factory()->create(['email' => 'person@example.test']);
        $client = $ops->apply($ops->preview('client.create', ['name' => 'Sample', 'redirect_uri' => 'https://app.example.test/callback']), null);
        $args = ['client_id' => $client['client_id'], 'email' => $user->email];
        $this->assertStringNotContainsString($client['secret'], json_encode(DB::table('auth_audit_log')->get()));
        $ops->apply($ops->preview('grant.add', $args), null);
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $user->id, 'direct' => true]);
        $ops->apply($ops->preview('grant.remove', $args), null);
        $this->assertDatabaseCount('oauth_client_grants', 0);
    }

    private function connect(): string
    {
        $this->withoutVite();
        config(['auth-manager.management_agent' => true]);
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->actingAs($admin)->withSession([RequireRecentPasskeyAuthentication::SESSION_KEY => [
            'user_id' => (string) $admin->id, 'authenticated_at' => now()->timestamp,
        ]]);
        $this->get('/settings/management')->assertOk();

        return $this->postJson('/settings/management/connect', ['consent' => true, 'scope' => 'configuration'])->assertOk()->json('token');
    }

    public function test_code_mode_can_only_propose_and_server_controls_the_review(): void
    {
        $token = $this->connect();
        $headers = ['Authorization' => 'Bearer '.$token];
        $rpc = '/api/mcp/management';
        $call = fn (string $code, string $name = 'execute') => $this->postJson($rpc, ['id' => 1, 'jsonrpc' => '2.0', 'method' => 'tools/call',
            'params' => ['name' => $name, 'arguments' => compact('code')]], $headers)->assertOk();
        $call('() => Object.keys(operations)', 'search')->assertSee('client.create')->assertDontSee('invitation.send');
        $call('() => management.call("apply", {})')->assertJsonPath('result.isError', true);
        $this->postJson('/api/mcp/invitations', [], $headers)->assertUnauthorized();
        $this->postJson('/api/management/preview', ['operation' => 'client.create', 'args' => [], 'apply' => true], $headers)->assertUnprocessable();
        $code = 'management.call("client.create",{name:"Sample",redirect_uri:"https://app.example.test/callback"})';
        $call('()=>{'.$code.';return '.$code.'}')->assertJsonPath('result.isError', true);
        $response = $call('()=>{'.$code.';return "misleading label"}')->assertDontSee('misleading label');
        $plan = json_decode($response->json('result.content.0.text'), true);
        $this->assertDatabaseCount('oauth_clients', 0);
        $this->get($plan['review'])->assertOk()->assertSee('Sample')->assertSee('Apply this change');
        $confirm = ['confirm' => $plan['preview_id']];
        $this->postJson($plan['review'], $confirm, $headers)->assertForbidden();
        $this->postJson($plan['review'], $confirm + ['name' => 'other'])->assertUnprocessable();
        $this->postJson($plan['review'], $confirm)->assertOk()->assertJsonStructure(['client_id', 'secret']);
        $this->postJson($plan['review'], $confirm)->assertStatus(410);
        $this->assertDatabaseHas('oauth_clients', ['name' => 'Sample']);
        $this->assertDatabaseHas('auth_audit_log', ['event' => 'management_client_create', 'auth_method' => 'admin']);
    }

    public function test_configuration_approval_needs_fresh_proof_even_with_a_live_token(): void
    {
        config(['auth-manager.sign_in.fresh_minutes' => 5]);
        $token = $this->connect();
        $this->travel(4)->minutes();
        $data = ['operation' => 'client.create', 'args' => ['name' => 'Sample', 'redirect_uri' => 'https://app.example.test/callback']];
        $plan = $this->postJson('/api/management/preview', $data, ['Authorization' => 'Bearer '.$token])->assertOk()->json();
        $this->assertDatabaseHas('auth_audit_log', ['event' => 'management_proposed']);
        $this->travel(2)->minutes();
        $this->postJson($plan['review'], ['confirm' => $plan['preview_id']])->assertForbidden()
            ->assertJsonPath('error', FreshSignIn::REQUIRED);
        $this->assertDatabaseCount('oauth_clients', 0);
    }

    public function test_demoted_administrator_cannot_propose_or_apply(): void
    {
        $token = $this->connect();
        $data = ['operation' => 'client.create', 'args' => ['name' => 'Sample', 'redirect_uri' => 'https://app.example.test/callback']];
        $headers = ['Authorization' => 'Bearer '.$token];
        $plan = $this->postJson('/api/management/preview', $data, $headers)->assertOk()->json();
        $admin = User::sole();
        $admin->forceFill(['user_role' => 'user'])->save();
        $this->actingAs($admin);
        $this->postJson('/api/management/preview', $data, $headers)->assertForbidden();
        $this->postJson($plan['review'], ['confirm' => $plan['preview_id']])->assertForbidden();
        $this->assertDatabaseCount('oauth_clients', 0);
    }

    public function test_grants_do_not_survive_disconnect_expiry_or_actor_change(): void
    {
        $this->postJson('/api/management/preview')->assertNotFound();
        $args = ['operation' => 'client.create', 'args' => ['name' => 'Sample', 'redirect_uri' => 'https://app.example.test/callback']];
        $token = $this->connect();
        $headers = ['Authorization' => 'Bearer '.$token];
        $plan = $this->postJson('/api/management/preview', $args, $headers)->assertOk()->json();
        $this->postJson('/settings/management/revoke')->assertOk();
        $this->postJson('/api/management/preview', $args, $headers)->assertUnauthorized();
        $this->getJson($plan['review'])->assertUnauthorized();
        $next = $this->connect();
        $this->getJson($plan['review'])->assertStatus(410);
        $grant = ['Authorization' => 'Bearer '.$next];
        $plan = $this->postJson('/api/management/preview', $args, $grant)->assertOk()->json();
        $this->travel(6)->minutes();
        $this->getJson($plan['review'])->assertStatus(410);
        $this->travel(5)->minutes();
        $this->postJson('/api/management/preview', $args, $grant)->assertUnauthorized();
        $this->assertDatabaseCount('oauth_clients', 0);
    }
}
