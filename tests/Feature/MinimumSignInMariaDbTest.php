<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\MinimumSignIn;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\Group;
use Tests\TestCase;

/** Connections are counted from JSON, whose missing and null values the engines treat differently. */
#[Group('mariadb')]
final class MinimumSignInMariaDbTest extends TestCase
{
    public function test_connections_below_a_level_are_counted(): void
    {
        $this->assertSame('auth_manager_ci', DB::connection()->getDatabaseName());
        $this->artisan('migrate:fresh')->assertSuccessful();
        config(['auth-manager.api_catalog' => ['apis' => ['records' => ['application' => 'records', 'lifetimes' => ['absolute' => 86400]]]]]);
        $application = RegisteredApplication::create(['key' => 'records', 'name' => 'Records', 'launch_url' => 'https://records.example.test', 'enabled' => true]);
        $acr = 'urn:auth-manager:acr:';
        foreach ([['acr' => $acr.'single'], ['acr' => $acr.'mfa'], ['acr' => $acr.'phishing-resistant'], ['acr' => null], ['amr' => []]] as $authentication) {
            $user = User::factory()->create();
            $client = (string) Str::uuid();
            DB::table('api_agents')->insert(['id' => $client, 'name' => 'Synthetic', 'redirect_uris' => '[]', 'user_id' => $user->id, 'created_at' => now(), 'updated_at' => now()]);
            (new ApiGrant)->forceFill([
                'user_id' => $user->id, 'client_id' => $client, 'api' => 'records', 'resource' => 'https://records.example.test/mcp',
                'policy_hash' => str_repeat('a', 64), 'scopes' => ['mcp:use'], 'credential_version' => 0, 'recovery_epoch' => 1,
                'authentication' => $authentication, 'redirect_uri' => 'https://client.example.test', 'challenge' => str_repeat('c', 43),
                'code_hash' => hash('sha256', $client), 'access_hash' => hash('sha256', $client.'a'), 'expires_at' => now()->addDay(),
            ])->save();
        }
        $minimum = app(MinimumSignIn::class);

        $this->assertSame([3, 4], [$minimum->affected($application, 'mfa'), $minimum->affected($application, 'phishing-resistant')]);
        $application->forceFill(['minimum_sign_in_on_refresh' => 'mfa'])->save();
        $this->assertSame([3, 1], [$minimum->ending($application), $minimum->affected($application, 'phishing-resistant')]);
    }
}
