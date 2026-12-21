<?php

namespace Tests\Embedded;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\ApiClients;
use BWH\AuthManager\Services\ApiAuthorization\ClientFingerprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** docs/agent-pilot.md, "Administration": embedded, the pages stay below the mount and on the provider's tables. */
final class EmbeddedApiClientAdminTest extends EmbeddedTestCase
{
    public function test_an_administrator_revokes_a_client_below_the_mount(): void
    {
        $fingerprint = ClientFingerprint::of(null, 'Agent', ['https://client.example.test/callback']);
        $person = app(EmbeddedContext::class)->run(function (): User {
            User::factory()->create(['email' => 'admin@example.test', 'password' => 'correct horse battery staple', 'user_role' => 'admin']);
            $person = User::factory()->create(['user_role' => 'user']);
            DB::table('api_agents')->insert(['id' => (string) Str::uuid(), 'name' => 'Agent', 'user_id' => $person->id,
                'redirect_uris' => '["https://client.example.test/callback"]', 'created_at' => now(), 'updated_at' => now()]);

            return $person;
        });
        $session = $this->providerSession($this->freshRequest()->get('/auth/login')->assertOk());
        $session = $this->providerSession($this->freshRequest()->withCookie('auth_manager_session', $session)
            ->post('/auth/login', ['email' => 'admin@example.test', 'password' => 'correct horse battery staple']));
        $as = fn (): static => $this->freshRequest()->withCookie('auth_manager_session', $session);

        $as()->get('/auth/admin/api-clients')->assertOk()->assertSee('/auth/admin/api-clients/'.$fingerprint);
        $as()->get('/auth/admin/api-clients/'.$fingerprint)->assertOk()->assertSee("/auth/admin/users/{$person->id}/api-access");
        $as()->get("/auth/admin/users/{$person->id}/api-access")->assertOk()->assertSee('No connections.');
        $as()->post("/auth/admin/api-clients/{$fingerprint}/revoke", ['confirm' => '1'])->assertStatus(303)
            ->assertRedirect(self::HOST.'/auth/admin/api-clients');
        app(EmbeddedContext::class)->run(function (): void {
            $this->assertSame(0, DB::table('api_agents')->count());
            $this->assertSame(1, AuthAuditLog::where('event', ApiClients::CLIENTS_REVOKED_EVENT)->count());
        });
    }
}
