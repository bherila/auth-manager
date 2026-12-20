<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Management\Configuration;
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

    public function test_direct_grants_require_a_current_static_client_and_exact_person(): void
    {
        $ops = app(Configuration::class);
        $user = User::factory()->create(['email' => 'person@example.test']);
        $client = $ops->apply($ops->preview('client.create', ['name' => 'Sample', 'redirect_uri' => 'https://app.example.test/callback']), null);
        $args = ['client_id' => $client['client_id'], 'email' => $user->email];
        $this->assertStringNotContainsString($client['secret'], json_encode(DB::table('auth_audit_log')->get()));
        $ops->apply($ops->preview('grant.add', $args), null);
        $this->assertDatabaseHas('oauth_client_grants', ['subject' => $user->id, 'direct' => true]);
        $ops->apply($ops->preview('grant.remove',$args),null);
        $this->assertDatabaseCount('oauth_client_grants',0);
    }
}
