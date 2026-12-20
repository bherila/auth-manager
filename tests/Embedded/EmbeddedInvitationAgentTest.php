<?php

namespace Tests\Embedded;

use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\InvitationAgent\Grant;
use BWH\AuthManager\Services\Management\Connection;

final class EmbeddedInvitationAgentTest extends EmbeddedTestCase
{
    public function test_management_review_stays_in_the_embedded_provider(): void
    {
        config(['auth-manager.management_agent' => true]);
        $token = app(EmbeddedContext::class)->run(function (): string {
            $admin = User::factory()->create(['user_role' => 'admin']);

            return app(Connection::class)->issue($admin, null);
        });
        $response = $this->postJson('/auth/api/management/preview', [
            'operation' => 'client.create', 'args' => ['name' => 'Sample', 'redirect_uri' => self::CALLBACK],
        ], ['Authorization' => 'Bearer '.$token])->assertOk();
        $this->assertSame('/auth/settings/management/'.$response->json('preview_id'), $response->json('review'));
        $this->assertDatabaseCount('users', 1);
        $this->assertDatabaseHas('users', ['email' => 'host-user@example.test']);
    }

    public function test_stateless_read_uses_the_provider_database_and_mount(): void
    {
        $token = app(EmbeddedContext::class)->run(function (): string {
            $app = RegisteredApplication::create(['key' => 'synthetic', 'name' => 'Synthetic', 'launch_url' => self::HOST, 'enabled' => true]);
            $admin = User::factory()->create(['user_role' => 'admin']);

            return app(Grant::class)->issue($admin, $app);
        });
        $response = $this->postJson('/auth/api/mcp/invitations', ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/call', 'params' => [
            'name' => 'execute', 'arguments' => ['code' => '() => invitations.call("manage")'],
        ]], ['Authorization' => 'Bearer '.$token])->assertOk();
        $this->assertSame('/auth/admin/applications?app=synthetic', json_decode($response->json('result.content.0.text'), true, flags: JSON_THROW_ON_ERROR)['result']['path']);
    }
}
