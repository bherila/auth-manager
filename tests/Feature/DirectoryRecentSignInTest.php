<?php

namespace Tests\Feature;

use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Tests\TestCase;

/**
 * Giving someone a credential, an address, a working account or access asks a provider
 * administrator for a recent sign-in, as changing administrators does. Taking those away asks
 * for none (docs/account-management-contract.md).
 */
final class DirectoryRecentSignInTest extends TestCase
{
    use RefreshDatabase;

    private const PASSWORD = 'long-temporary-password';

    private User $admin;

    private User $target;

    private string $client;

    protected function setUp(): void
    {
        parent::setUp();
        Mail::fake();
        $this->admin = User::factory()->create(['user_role' => 'admin']);
        $this->target = User::factory()->create(['user_role' => 'user', 'email' => 'person@example.test']);
        $this->client = (string) Str::uuid();
        DB::table('oauth_clients')->insert([
            'id' => $this->client, 'name' => 'Example Application', 'secret' => 'secret',
            'redirect_uris' => json_encode(['https://app.example.test/oauth/callback']),
            'grant_types' => json_encode(['authorization_code', 'refresh_token']),
            'revoked' => false, 'created_at' => now(), 'updated_at' => now(),
        ]);
    }

    public function test_a_session_of_unknown_age_cannot_change_a_sign_in_or_give_access(): void
    {
        $disabled = User::factory()->create(['user_role' => 'user', 'disabled_at' => now()]);
        $before = $this->target->fresh()->only(['email', 'password', 'credential_version']);
        $this->actingAs($this->admin)->withSession([EnsureCredentialVersion::SESSION_KEY => 0]);

        foreach ($this->widening($disabled) as $name => $send) {
            $this->assertRefused($send(), $name);
        }
        // The administrator's own account is no exception.
        $this->assertRefused($this->putJson("/api/admin/users/{$this->admin->id}/password", ['password' => self::PASSWORD, 'password_confirmation' => self::PASSWORD]), 'own password');
        $this->assertRefused($this->patchJson("/api/admin/users/{$this->admin->id}/email", ['email' => 'other@example.test']), 'own email');

        $this->assertSame($before, $this->target->fresh()->only(['email', 'password', 'credential_version']));
        $this->assertNotNull($disabled->fresh()->disabled_at);
        $this->assertDatabaseMissing('users', ['email' => 'new-person@example.test']);
        $this->assertFalse(app(OAuthClientGrantService::class)->allows((string) $this->target->id, $this->client));
    }

    public function test_a_proof_older_than_the_window_or_for_someone_else_is_refused(): void
    {
        $this->freezeTime();
        foreach ([
            ['user_id' => (string) $this->admin->id, 'authenticated_at' => now()->subSeconds(FreshSignIn::seconds() + 1)->timestamp],
            ['user_id' => (string) $this->target->id, 'authenticated_at' => now()->timestamp],
        ] as $proof) {
            $this->recentlySignedIn($this->admin)->withSession([RequireRecentPasskeyAuthentication::SESSION_KEY => $proof]);
            $this->assertRefused($this->putJson("/api/admin/users/{$this->target->id}/password", ['password' => self::PASSWORD, 'password_confirmation' => self::PASSWORD]), 'password');
        }
    }

    public function test_a_recent_sign_in_allows_each_of_them(): void
    {
        $disabled = User::factory()->create(['user_role' => 'user', 'disabled_at' => now()]);
        $this->recentlySignedIn($this->admin);

        foreach ($this->widening($disabled) as $name => $send) {
            $this->assertContains($send()->getStatusCode(), [200, 201], $name);
        }
        $this->assertSame('changed@example.test', $this->target->fresh()->email);
        $this->assertNull($disabled->fresh()->disabled_at);
        $this->assertDatabaseHas('users', ['email' => 'new-person@example.test']);
        $this->assertTrue(app(OAuthClientGrantService::class)->allows((string) $this->target->id, $this->client));
    }

    /** A federated administrator's proof of administration, from a fresh upstream sign-in, counts as it does for roles. */
    public function test_an_administration_proof_counts(): void
    {
        $this->actingAs($this->admin)->withSession([
            EnsureCredentialVersion::SESSION_KEY => 0,
            ProviderAdministrators::CONFIRMATION_KEY => ['user_id' => (string) $this->admin->id, 'credential_version' => 0, 'authenticated_at' => now()->timestamp],
        ]);

        $this->putJson("/api/admin/users/{$this->target->id}/clients/{$this->client}")->assertOk();
        $this->putJson("/api/admin/users/{$this->target->id}/password", ['password' => self::PASSWORD, 'password_confirmation' => self::PASSWORD])->assertOk();
    }

    /** Stopping an account, ending its sessions and taking access away must never wait for a sign-in. */
    public function test_taking_away_needs_no_recent_sign_in(): void
    {
        app(OAuthClientGrantService::class)->grant((string) $this->target->id, $this->client);
        $this->actingAs($this->admin)->withSession([EnsureCredentialVersion::SESSION_KEY => 0]);

        $this->deleteJson("/api/admin/users/{$this->target->id}/clients/{$this->client}")->assertOk();
        $this->assertFalse(app(OAuthClientGrantService::class)->allows((string) $this->target->id, $this->client));
        $this->patchJson("/api/admin/users/{$this->target->id}/name", ['name' => 'Renamed Person'])->assertOk();
        $this->postJson("/api/admin/users/{$this->target->id}/disable")->assertOk();
        $this->assertNotNull($this->target->fresh()->disabled_at);
        $this->assertSame(1, (int) $this->target->fresh()->credential_version);
    }

    /** @return array<string, callable(): TestResponse> */
    private function widening(User $disabled): array
    {
        return [
            'create' => fn () => $this->postJson('/api/admin/users', [
                'name' => 'New Person', 'email' => 'new-person@example.test', 'password' => self::PASSWORD,
                'password_confirmation' => self::PASSWORD, 'enabled' => true, 'client_ids' => [],
            ]),
            'enable' => fn () => $this->postJson("/api/admin/users/{$disabled->id}/enable"),
            'grant' => fn () => $this->putJson("/api/admin/users/{$this->target->id}/clients/{$this->client}"),
            'email' => fn () => $this->patchJson("/api/admin/users/{$this->target->id}/email", ['email' => 'changed@example.test']),
            'password' => fn () => $this->putJson("/api/admin/users/{$this->target->id}/password", ['password' => self::PASSWORD, 'password_confirmation' => self::PASSWORD]),
        ];
    }

    private function assertRefused(TestResponse $response, string $name): void
    {
        $this->assertSame(403, $response->getStatusCode(), $name);
        $response->assertJsonPath('error', FreshSignIn::REQUIRED)->assertJsonPath('purpose', FreshSignIn::ADMIN)
            ->assertJsonPath('message', "Sign in again before changing a person's sign-in or giving access.");
    }
}
