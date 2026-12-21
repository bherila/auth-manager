<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationAdmission;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\InvitationAgent\Runner;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Testing\TestResponse;
use Tests\TestCase;

final class InvitationAgentTest extends TestCase
{
    use RefreshDatabase;

    private const CONNECT = '/api/admin/applications/sample/access/invitation-agent';

    private const RPC = '/api/mcp/invitations';

    private User $actor;

    private RegisteredApplication $application;

    protected function setUp(): void
    {
        parent::setUp();
        $this->actor = User::factory()->create(['user_role' => 'admin']);
        $this->application = RegisteredApplication::create(['key' => 'sample', 'name' => 'Synthetic', 'launch_url' => 'https://sample.example.test', 'enabled' => true]);
    }

    private function authorize(): string
    {
        $this->actingAs($this->actor)->withSession([RequireRecentPasskeyAuthentication::SESSION_KEY => [
            'user_id' => (string) $this->actor->id, 'authenticated_at' => now()->timestamp,
        ]]);

        return $this->postJson(self::CONNECT, ['consent' => true])->assertOk()->assertJsonPath('endpoint', self::RPC)->json('token');
    }

    private function runTool(string $token, string $code, string $name = 'execute'): TestResponse
    {
        return $this->postJson(self::RPC, ['id' => 1, 'jsonrpc' => '2.0', 'method' => 'tools/call', 'params' => [
            'name' => $name, 'arguments' => ['code' => $code],
        ]], ['Authorization' => 'Bearer '.$token]);
    }

    public function test_requires_consent_recent_auth_and_current_admin_grant(): void
    {
        $this->actingAs(User::factory()->create(['user_role' => 'user']))->postJson(self::CONNECT, ['consent' => true])->assertForbidden();
        $this->actingAs($this->actor)->postJson(self::CONNECT)->assertUnprocessable();
        $this->postJson(self::CONNECT, ['consent' => true])->assertForbidden();
        $token = $this->authorize();
        $this->postJson(self::RPC, ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list'])->assertUnauthorized();
        $this->postJson(self::RPC, ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list'], ['Authorization' => 'Bearer '.$token])
            ->assertOk()->assertJsonCount(2, 'result.tools')->assertJsonPath('result.tools.0.name', 'search')->assertJsonPath('result.tools.1.name', 'execute');
        $this->deleteJson(self::CONNECT)->assertOk();
        $this->assertDatabaseHas(AuthAuditLog::class, ['event' => 'invitation_agent_connected', 'acting_user_id' => $this->actor->id]);
        $this->assertDatabaseHas(AuthAuditLog::class, ['event' => 'invitation_agent_revoked', 'acting_user_id' => $this->actor->id]);
        $this->runTool($token, '() => 1')->assertUnauthorized();
        $token = $this->authorize();
        $this->travel(11)->minutes();
        $this->runTool($token, '() => 1')->assertUnauthorized();
        $token = $this->authorize();
        $this->actor->forceFill(['user_role' => 'user'])->save();
        $this->runTool($token, '() => 1')->assertUnauthorized();
    }

    public function test_report_is_scoped_to_application_and_checks_permissions_without_disclosing_secrets(): void
    {
        $member = User::factory()->create(['name' => 'Local Member']);
        $other = User::factory()->create(['name' => 'Outside Member']);
        $another = RegisteredApplication::create(['key' => 'outside', 'name' => 'Outside', 'launch_url' => 'https://outside.example.test', 'enabled' => true]);
        foreach ([[$this->application, $member], [$another, $other]] as [$app,$person]) {
            ApplicationAdmission::create(['registered_application_id' => $app->id, 'subject' => $person->id, 'source' => 'invitation', 'invited_by' => $this->actor->id, 'admitted_at' => now()]);
        }
        $invitation = AccessInvitation::forceCreate([
            'application' => 'sample', 'email' => 'invitee@example.test', 'email_normalized' => 'invitee@example.test',
            'token_hash' => hash('sha256', 'synthetic'), 'inviter_id' => $this->actor->id, 'inviter_credential_version' => 0,
            'access' => ['application_admin' => false, 'workspaces' => []], 'expires_at' => now()->addDay(),
        ]);
        $token = $this->authorize();
        $this->runTool($token, '() => operations', 'search')->assertSee('permission');
        $response = $this->runTool($token, '() => {const member = invitations.call("tree").members.find(m => m.parent);return {member,permission: invitations.call("permission",{member:member.id}), history:invitations.call("history")}}')
            ->assertOk()->assertDontSee($member->email)->assertDontSee($other->name)->assertDontSee($token);
        $result = json_decode($response->json('result.content.0.text'), true, flags: JSON_THROW_ON_ERROR)['result'];
        $this->assertSame($member->name, $result['member']['label']);
        $this->assertSame($this->actor->id, $result['member']['parent']);
        $this->assertFalse($result['permission']['in_force']);
        $this->assertNull($result['permission']['allowed']);
        $this->assertSame([['id' => $invitation->id, 'status' => 'pending', 'sent' => $invitation->created_at->toDateString()]], $result['history']);
        $response->assertDontSee('invitee@example.test')->assertDontSee($invitation->token_hash);

        foreach (['() => invitations.call("permission", {member:'.$other->id.'})', '() => invitations.call("send")', '() => {while(true){}}', '() => process.env'] as $code) {
            $this->runTool($token, $code)->assertJsonPath('result.isError', true);
        }
        $this->application->update(['enabled' => false]);
        $this->runTool($token, '() => 1')->assertUnauthorized();
    }

    public function test_a_program_cannot_outgrow_its_memory(): void
    {
        $runner = new Runner;
        // 2.4 GB of array slots when nothing stops it. The engine's own limit does not.
        $grow = '() => { const all = []; try { for (let i = 0; i < 3000; i++) all.push(new Array(100000).fill(1)) } catch (error) { const held = all.length; all.length = 0; return held } return all.length }';
        $held = $runner->run($grow, null, fn () => null);
        $this->assertGreaterThan(0, $held);
        $this->assertLessThan(100, $held);
        $this->assertSame(2, $runner->run('() => 1 + 1', null, fn () => null));
    }

    public function test_relative_binary_is_refused_before_issuing_a_connection(): void
    {
        config(['application-invitations.agent_node' => './node']);
        $this->actingAs($this->actor)->withSession([RequireRecentPasskeyAuthentication::SESSION_KEY => [
            'user_id' => (string) $this->actor->id, 'authenticated_at' => now()->timestamp,
        ]])->postJson(self::CONNECT, ['consent' => true])->assertStatus(503);
    }
}
