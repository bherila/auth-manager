<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\TestCase;

/** Switching an application to its access list from the admin UI, and what decides one person's access. */
class AccessListActivationApiTest extends TestCase
{
    use RefreshDatabase;

    private User $admin;

    protected function setUp(): void
    {
        parent::setUp();
        $this->admin = User::factory()->create(['user_role' => 'admin', 'name' => 'Admin Example']);
    }

    public function test_only_provider_administrators_activate_or_read_a_person_s_applications(): void
    {
        [$application] = $this->application();
        $person = User::factory()->create(['user_role' => 'user']);

        $this->postJson("/api/admin/applications/{$application->key}/access/activation", ['apply' => true])->assertUnauthorized();
        $this->actingAs($person)->postJson("/api/admin/applications/{$application->key}/access/activation", ['apply' => true])->assertForbidden();
        $this->actingAs($person)->getJson("/api/admin/users/{$person->id}/applications")->assertForbidden();
        $this->assertFalse($application->fresh()->hasActiveAccessList());
    }

    public function test_a_preview_names_what_would_change_and_writes_nothing(): void
    {
        [$application, $clientId] = $this->application();
        $direct = User::factory()->create(['user_role' => 'user', 'name' => 'Direct Person']);
        app(OAuthClientGrantService::class)->grant((string) $direct->id, $clientId);

        $response = $this->actingAs($this->admin)->postJson("/api/admin/applications/{$application->key}/access/activation", ['apply' => false])
            ->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJsonPath('activation.applied', false)
            ->assertJsonPath('activation.proposed.0.principal', 'person')
            ->assertJsonPath('activation.proposed.0.label', 'Direct Person')
            ->assertJsonMissingPath('application');

        $this->assertSame(0, $response->json('activation.revoked_total'));
        $this->assertFalse($application->fresh()->hasActiveAccessList());
        $this->assertSame(0, ApplicationAccessEntry::query()->count());
        $this->assertDatabaseMissing('auth_audit_log', ['event' => 'access_list_activated']);
    }

    public function test_apply_turns_the_list_on_and_returns_it(): void
    {
        [$application, $clientId] = $this->application();
        $direct = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $direct->id, $clientId);

        $this->actingAs($this->admin)->postJson("/api/admin/applications/{$application->key}/access/activation", ['apply' => true])
            ->assertOk()
            ->assertJsonPath('activation.applied', true)
            ->assertJsonPath('application.access_list_active', true)
            ->assertJsonPath('entries.0.subject', (string) $direct->id);

        $this->assertTrue($application->fresh()->hasActiveAccessList());
        $this->assertTrue(app(OAuthClientGrantService::class)->allows((string) $direct->id, $clientId));
        $this->actingAs($this->admin)->postJson("/api/admin/applications/{$application->key}/access/activation", ['apply' => true])
            ->assertUnprocessable();
    }

    public function test_an_application_with_sign_up_needs_an_explicit_choice_before_apply(): void
    {
        [$application, $clientId] = $this->application();
        config(['auth-manager.application_registration.applications' => [$application->key]]);
        $person = User::factory()->create(['user_role' => 'user']);

        $closed = $this->actingAs($this->admin)->postJson("/api/admin/applications/{$application->key}/access/activation", ['apply' => false])
            ->assertOk()->assertJsonPath('activation.sign_up_enabled', true);
        // The preview follows the sign-up choice, so what it shows is what Apply will do.
        $open = $this->actingAs($this->admin)->postJson("/api/admin/applications/{$application->key}/access/activation", ['apply' => false, 'everyone' => true])
            ->assertOk()->assertJsonPath('activation.proposed.0.principal', 'everyone');
        $this->assertNotContains('everyone', array_column($closed->json('activation.proposed'), 'principal'));
        $this->assertContains((string) $person->id, array_column($open->json('activation.granted'), 'subject'));
        $this->assertGreaterThan($closed->json('activation.granted_total'), $open->json('activation.granted_total'));
        $this->assertFalse($application->fresh()->hasActiveAccessList());
        $this->assertFalse(app(OAuthClientGrantService::class)->allows((string) $person->id, $clientId));
        $this->actingAs($this->admin)->postJson("/api/admin/applications/{$application->key}/access/activation", ['apply' => true])
            ->assertUnprocessable()->assertJsonValidationErrors('application');
        $this->assertFalse($application->fresh()->hasActiveAccessList());

        $this->actingAs($this->admin)->postJson("/api/admin/applications/{$application->key}/access/activation", ['apply' => true, 'everyone' => true])
            ->assertOk()->assertJsonPath('entries.0.principal', 'everyone');
        $this->assertTrue(app(OAuthClientGrantService::class)->allows((string) $person->id, $clientId));
    }

    public function test_deactivate_returns_to_grants_and_refuses_a_list_grants_cannot_express(): void
    {
        [$application, $clientId] = $this->application();
        $direct = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $direct->id, $clientId);
        $this->actingAs($this->admin)->postJson("/api/admin/applications/{$application->key}/access/activation", ['apply' => true])->assertOk();

        $this->actingAs($this->admin)->putJson("/api/admin/applications/{$application->key}/access/entries", ['principal' => 'all_users', 'effect' => 'allow'])->assertOk();
        $this->actingAs($this->admin)->deleteJson("/api/admin/applications/{$application->key}/access/activation")->assertUnprocessable();
        $this->assertTrue($application->fresh()->hasActiveAccessList());

        $entry = ApplicationAccessEntry::query()->where('principal', 'all_users')->firstOrFail();
        $this->actingAs($this->admin)->deleteJson("/api/admin/applications/{$application->key}/access/entries/{$entry->id}")->assertOk();
        $this->actingAs($this->admin)->deleteJson("/api/admin/applications/{$application->key}/access/activation")
            ->assertOk()->assertJsonPath('application.access_list_active', false)->assertJsonPath('deactivated.direct', 1);
        $this->assertFalse($application->fresh()->hasActiveAccessList());
        $this->assertTrue(app(OAuthClientGrantService::class)->allows((string) $direct->id, $clientId));
    }

    public function test_a_person_s_applications_say_what_decides_their_access(): void
    {
        [$listed, $listedClient] = $this->application('listed');
        [$granted, $grantedClient] = $this->application('granted');
        [$grouped, $groupedClient] = $this->application('grouped');
        $person = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $person->id, $grantedClient);
        $group = (int) $this->actingAs($this->admin)->postJson('/api/admin/groups', ['name' => 'Staff', 'description' => null])->assertCreated()->json('group.id');
        $this->actingAs($this->admin)->putJson("/api/admin/groups/{$group}/clients/{$groupedClient}")->assertOk();
        $this->actingAs($this->admin)->putJson("/api/admin/groups/{$group}/members/{$person->id}")->assertOk();

        $this->actingAs($this->admin)->postJson("/api/admin/applications/{$listed->key}/access/activation", ['apply' => true])->assertOk();
        $this->actingAs($this->admin)->putJson("/api/admin/applications/{$listed->key}/access/entries", ['principal' => 'all_users', 'effect' => 'allow'])->assertOk();
        $this->actingAs($this->admin)->putJson("/api/admin/applications/{$listed->key}/access/entries", ['principal' => 'person', 'subject' => $person->id, 'effect' => 'deny'])->assertOk();

        $applications = collect($this->actingAs($this->admin)->getJson("/api/admin/users/{$person->id}/applications")
            ->assertOk()->assertHeader('Cache-Control', 'no-store, private')->json('applications'))->keyBy('key');

        $this->assertFalse($applications['listed']['allowed']);
        $this->assertSame(['deny'], array_column($applications['listed']['deciding'], 'effect'));
        $this->assertNull($applications['listed']['grants']);
        $this->assertTrue($applications['granted']['allowed']);
        $this->assertSame(['direct' => true, 'groups' => []], $applications['granted']['grants']);
        $this->assertTrue($applications['grouped']['allowed']);
        $this->assertSame(['direct' => false, 'groups' => ['Staff']], $applications['grouped']['grants']);
        $this->assertTrue($this->allows($person, $groupedClient));
        $this->assertFalse($this->allows($person, $listedClient));
    }

    /** @return array{0: RegisteredApplication, 1: string} */
    private function application(?string $key = null): array
    {
        $application = RegisteredApplication::query()->create([
            'key' => $key ?? 'example-'.Str::lower(Str::random(6)),
            'name' => 'Example Application',
            'launch_url' => 'https://app.example.test',
            'enabled' => true,
        ]);
        $clientId = (string) Str::uuid();
        DB::table('oauth_clients')->insert([
            'id' => $clientId, 'name' => 'Example Application', 'secret' => null,
            'redirect_uris' => json_encode(['https://app.example.test/oauth/callback']),
            'grant_types' => json_encode(['authorization_code', 'refresh_token']),
            'revoked' => false, 'created_at' => now(), 'updated_at' => now(),
        ]);
        DB::table('registered_application_clients')->insert(['registered_application_id' => $application->id, 'oauth_client_id' => $clientId]);

        return [$application, $clientId];
    }

    private function allows(User $user, string $clientId): bool
    {
        return app(OAuthClientGrantService::class)->allows((string) $user->id, $clientId);
    }
}
