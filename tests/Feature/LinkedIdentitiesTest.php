<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Http\Controllers\OAuthUserController;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\EmergencyAccessDesignation;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\DirectoryAdminService;
use BWH\AuthManager\Services\Federation\FederationAudit;
use BWH\AuthManager\Services\Federation\LinkedIdentities;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Laravel\Passport\AccessToken;
use Laravel\Passport\ClientRepository;
use Tests\TestCase;

/**
 * Upstream identities linked to local accounts (docs/federation.md, "Linked identities"). Issue
 * #228, phase 1: A1 to A7, and gotchas G38 and G39. Synthetic data only.
 */
class LinkedIdentitiesTest extends TestCase
{
    use RefreshDatabase;

    private const ISSUER = 'https://family-id.example.test';

    protected function setUp(): void
    {
        parent::setUp();
        config(['auth-manager.federation.enabled' => true, 'auth-manager.federation.allowed_issuers' => []]);
    }

    public function test_a1_a_second_row_for_one_issuer_and_subject_fails_at_the_database_and_case_is_significant(): void
    {
        $provider = $this->provider();
        [$first, $second, $third] = User::factory()->count(3)->create()->all();
        $this->row($first, $provider, 'SyntheticSubject1');
        // Differs only in letter case: a different upstream identity.
        $this->row($second, $provider, 'syntheticsubject1');
        $this->assertSame(2, LinkedIdentity::query()->count());

        $this->expectException(UniqueConstraintViolationException::class);
        $this->row($third, $provider, 'SyntheticSubject1');
    }

    public function test_a2_a_second_link_for_one_account_and_provider_is_refused(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create();
        $this->provider();
        $this->recent($admin)->postJson($this->url($person), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])->assertCreated();
        $this->recent($admin)->postJson($this->url($person), ['provider' => 'family', 'upstream_subject' => 'UpstreamTwo'])
            ->assertUnprocessable()->assertJsonValidationErrors('user');
        $this->assertSame(1, LinkedIdentity::query()->count());

        // The database refuses it too, whatever gets past the service.
        $this->expectException(UniqueConstraintViolationException::class);
        $this->row($person, IdentityProvider::query()->sole(), 'UpstreamThree');
    }

    public function test_one_upstream_identity_links_to_one_account_only(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        [$first, $second] = User::factory()->count(2)->create()->all();
        $this->provider();
        $this->recent($admin)->postJson($this->url($first), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])->assertCreated();
        $this->recent($admin)->postJson($this->url($second), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])
            ->assertUnprocessable()->assertJsonValidationErrors('upstream_subject');
    }

    public function test_a3_linking_and_unlinking_leave_the_local_subject_and_identity_claim_unchanged(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create();
        $subject = $person->fresh()->providerSubject();
        $this->provider();
        $before = $this->identity($person->fresh());

        $link = $this->recent($admin)->postJson($this->url($person), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])->assertCreated()->json('linked_identity.id');
        $this->assertSame($subject, $person->fresh()->providerSubject());
        $linked = $this->identity($person->fresh());
        $this->assertSame($before['sub'], $linked['sub']);
        // No upstream issuer or subject reaches a relying application.
        $this->assertStringNotContainsString('UpstreamOne', (string) json_encode($linked));
        $this->assertStringNotContainsString('family-id.example.test', (string) json_encode($linked));

        $this->recent($admin)->deleteJson($this->url($person)."/{$link}")->assertOk()->assertJsonPath('linked_identities', []);
        $this->assertSame($subject, $person->fresh()->providerSubject());
        $this->assertSame($before['sub'], $this->identity($person->fresh())['sub']);
    }

    public function test_a4_a_link_records_how_and_when_it_was_made_and_only_an_upstream_sign_in_moves_last_authenticated_at(): void
    {
        $this->freezeTime();
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create();
        $this->provider();
        $this->recent($admin)->postJson($this->url($person), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])->assertCreated()
            ->assertJsonPath('linked_identity.linked_by', 'admin')
            ->assertJsonPath('linked_identity.verification_source', 'administrator')
            ->assertJsonPath('linked_identity.last_authenticated_at', null);
        $link = LinkedIdentity::query()->sole();
        $this->assertSame(LinkedIdentity::LINKED_BY_ADMIN, $link->linked_by);
        $this->assertSame(now()->getTimestamp(), $link->linked_at->getTimestamp());
        $this->assertNull($link->last_authenticated_at);
        $this->assertNull($link->window_renewed_at);
        $this->assertSame(LinkedIdentity::VERIFIED_BY_ADMINISTRATOR, $link->verification_source);

        // Administrative changes elsewhere leave it alone.
        $this->travel(5)->minutes();
        $this->recent($admin)->patchJson("/api/admin/users/{$person->id}/name", ['name' => 'Renamed Person'])->assertOk();
        $this->assertNull($link->fresh()->last_authenticated_at);

        $signedIn = now()->subSecond();
        app(LinkedIdentities::class)->recordUpstreamSignIn($link->fresh(), $signedIn);
        $link = $link->fresh();
        $this->assertSame($signedIn->getTimestamp(), $link->last_authenticated_at->getTimestamp());
        // The refresh window's renewal is its own timestamp.
        $this->assertSame($signedIn->getTimestamp(), $link->window_renewed_at->getTimestamp());
        $link->forceFill(['window_renewed_at' => $signedIn->copy()->subDay()])->save();
        $this->assertNotEquals($link->fresh()->last_authenticated_at, $link->fresh()->window_renewed_at);
    }

    public function test_a5_every_json_contract_carries_linked_identities_as_a_list(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create();
        $this->provider();
        $this->recent($admin)->getJson("/api/admin/users/{$person->id}")->assertOk()->assertJsonPath('user.linked_identities', []);
        $this->recent($admin)->postJson($this->url($person), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])->assertCreated();

        $show = $this->recent($admin)->getJson("/api/admin/users/{$person->id}")->assertOk();
        $this->assertTrue(array_is_list($show->json('user.linked_identities')));
        $this->assertCount(1, $show->json('user.linked_identities'));
        $show->assertJsonPath('user.linked_identities.0.provider.key', 'family')
            ->assertJsonPath('user.linked_identities.0.issuer', self::ISSUER)
            ->assertJsonPath('user.linked_identities.0.upstream_subject', 'UpstreamOne');
        $listed = collect($this->recent($admin)->getJson('/api/admin/users')->json('users'))->keyBy('id');
        $this->assertCount(1, $listed[$person->id]['linked_identities']);
        $this->assertSame([], $listed[$admin->id]['linked_identities']);
        $this->recent($admin)->getJson($this->url($person))->assertOk()->assertJsonCount(1, 'linked_identities');

        // Account settings show the list while federation is enabled, and nothing while it is off.
        $this->withoutVite()->flushSession()->actingAs($person->fresh())->get('/settings')->assertOk()->assertSee('Linked sign-in')->assertSee('Family instance');
        config(['auth-manager.federation.enabled' => false]);
        $this->withoutVite()->flushSession()->actingAs($person->fresh())->get('/settings')->assertOk()->assertDontSee('Linked sign-in');
    }

    public function test_a6_after_the_account_is_deleted_its_pair_links_to_nothing_until_an_explicit_new_binding(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        [$person, $other] = User::factory()->count(2)->create()->all();
        $this->provider();
        $this->recent($admin)->postJson($this->url($person), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])->assertCreated();
        $links = app(LinkedIdentities::class);
        $this->assertTrue($links->resolve(self::ISSUER, 'UpstreamOne')?->is($person));
        $this->assertNull($links->resolve(self::ISSUER, 'upstreamone'));
        $this->assertNull($links->resolve(self::ISSUER.'/', 'UpstreamOne'));

        app(DirectoryAdminService::class)->tombstone($this->request($admin), $admin, $person);
        $this->assertNull($links->resolve(self::ISSUER, 'UpstreamOne'));
        $row = LinkedIdentity::query()->sole();
        $this->assertNull($row->user_id);
        $this->assertSame($person->id, $row->former_user_id);
        $this->assertSame(LinkedIdentity::RETIRED_ACCOUNT_DELETED, $row->retired_reason);
        // Purging the account keeps the claim.
        $person->forceDelete();
        $this->assertSame(1, LinkedIdentity::query()->count());
        $this->assertNull($links->resolve(self::ISSUER, 'UpstreamOne'));

        // Only an explicit, audited binding takes the pair over.
        $this->recent($admin)->postJson($this->url($other), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])->assertCreated();
        $this->assertTrue($links->resolve(self::ISSUER, 'UpstreamOne')?->is($other));
        $this->assertTrue(AuthAuditLog::query()->where('event', FederationAudit::EVENT_IDENTITY_LINKED)->where('user_id', $other->id)->sole()->metadata['rebound_retired_pair']);
    }

    public function test_a6_after_the_provider_is_deleted_its_pairs_link_to_nothing(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create();
        $this->provider();
        $link = $this->recent($admin)->postJson($this->url($person), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])->assertCreated()->json('linked_identity.id');
        // A provider with active links is not deleted out from under them.
        $this->recent($admin)->deleteJson('/api/admin/federation/providers/family')->assertUnprocessable();
        $this->recent($admin)->deleteJson($this->url($person)."/{$link}")->assertOk();
        $this->recent($admin)->deleteJson('/api/admin/federation/providers/family')->assertNoContent();

        $this->provider();
        $this->assertNull(app(LinkedIdentities::class)->resolve(self::ISSUER, 'UpstreamOne'));
        $row = LinkedIdentity::query()->sole();
        $this->assertNull($row->identity_provider_id);
        $this->assertSame(self::ISSUER, $row->issuer);
    }

    public function test_a7_an_account_owner_cannot_bind_an_upstream_subject_of_their_choosing(): void
    {
        $person = User::factory()->create();
        $this->provider();
        // The administrator's binding names a subject; the owner's own linking takes none from the
        // request (FederatedSignInTest): it links only the upstream identity this browser signed in as.
        foreach (Route::getRoutes()->getRoutes() as $route) {
            if (str_contains($route->uri(), 'linked-identities') && ! str_starts_with($route->uri(), 'api/admin/')) {
                $this->assertContains($route->uri(), ['settings/linked-identities', 'settings/linked-identities/confirm']);
            }
        }
        $this->recent($person)->postJson($this->url($person), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])->assertForbidden();
        $this->recent($person->fresh())->post('/settings/linked-identities', ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])
            ->assertRedirect(route('auth-manager.settings.account'));
        $this->assertSame(0, LinkedIdentity::query()->count());
    }

    public function test_binding_needs_recent_authentication_and_federation_and_a_valid_subject(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create();
        $this->provider();
        $this->actingAs($admin)->withSession([EnsureCredentialVersion::SESSION_KEY => 0])
            ->postJson($this->url($person), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])->assertForbidden();
        foreach (['', 'has space', str_repeat('a', 65), "caf\u{e9}", '0123', str_repeat('a', 192)] as $subject) {
            $this->recent($admin)->postJson($this->url($person), ['provider' => 'family', 'upstream_subject' => $subject])->assertUnprocessable();
        }
        config(['auth-manager.federation.enabled' => false]);
        $this->recent($admin)->postJson($this->url($person), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])->assertNotFound();
        $this->assertSame(0, LinkedIdentity::query()->count());
    }

    public function test_an_emergency_access_administrator_cannot_be_linked(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $emergency = User::factory()->create(['user_role' => 'admin']);
        EmergencyAccessDesignation::query()->create(['user_id' => $emergency->id, 'designated_by' => $admin->id, 'designated_at' => now()]);
        $this->provider();
        $this->recent($admin)->postJson($this->url($emergency), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])
            ->assertUnprocessable()->assertJsonValidationErrors('user');
    }

    public function test_unlinking_advances_the_credential_generation_and_is_audited_without_upstream_claims(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create();
        $this->provider();
        $link = $this->recent($admin)->postJson($this->url($person), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])->assertCreated()->json('linked_identity.id');
        $this->assertSame(0, (int) $person->fresh()->credential_version);
        $this->recent($admin)->deleteJson($this->url($person)."/{$link}")->assertOk();
        $this->assertSame(1, (int) $person->fresh()->credential_version);
        // Gone is gone: a second unlink, or one through another account, finds nothing.
        $this->recent($admin)->deleteJson($this->url($person)."/{$link}")->assertNotFound();

        $rows = AuthAuditLog::query()->whereIn('event', [FederationAudit::EVENT_IDENTITY_LINKED, FederationAudit::EVENT_IDENTITY_UNLINKED])->orderBy('id')->get();
        $this->assertCount(2, $rows);
        foreach ($rows as $row) {
            $this->assertSame($admin->id, $row->acting_user_id);
            $this->assertSame($person->id, $row->user_id);
            $this->assertSame(hash('sha256', 'UpstreamOne'), $row->metadata['upstream_subject_sha256']);
            $this->assertSame(self::ISSUER, $row->metadata['issuer']);
            $this->assertStringNotContainsString('UpstreamOne', (string) json_encode($row->metadata));
        }
        $this->assertSame(['linked_identity_id', 'identity_provider_id', 'issuer', 'upstream_subject_sha256', 'linked_by', 'rebound_retired_pair'], array_keys($rows[0]->metadata));
        $this->assertSame(['linked_identities'], $rows[1]->metadata['changed_fields']);
    }

    public function test_an_unlink_through_another_account_is_not_found(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        [$person, $other] = User::factory()->count(2)->create()->all();
        $this->provider();
        $link = $this->recent($admin)->postJson($this->url($person), ['provider' => 'family', 'upstream_subject' => 'UpstreamOne'])->assertCreated()->json('linked_identity.id');
        $this->recent($admin)->deleteJson($this->url($other)."/{$link}")->assertNotFound();
        $this->assertNotNull(app(LinkedIdentities::class)->resolve(self::ISSUER, 'UpstreamOne'));
    }

    private function provider(): IdentityProvider
    {
        $provider = new IdentityProvider;
        $provider->forceFill(['key' => 'family', 'display_name' => 'Family instance', 'type' => 'auth_manager', 'issuer' => self::ISSUER,
            'client_id' => 'synthetic-client', 'enabled' => true, 'callback_issuer_policy' => 'required'])->save();

        return $provider;
    }

    private function row(User $user, IdentityProvider $provider, string $subject): void
    {
        DB::table('linked_identities')->insert([
            'user_id' => $user->id, 'identity_provider_id' => $provider->id, 'issuer' => $provider->issuer, 'upstream_subject' => $subject,
            'linked_by' => 'admin', 'linked_at' => now(), 'verification_source' => 'administrator', 'created_at' => now(), 'updated_at' => now(),
        ]);
    }

    private function url(User $user): string
    {
        return "/api/admin/users/{$user->id}/linked-identities";
    }

    /** @return array<string, mixed> */
    private function identity(User $user): array
    {
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Example Consumer', ['https://consumer.example.test/oauth/callback']);
        $tokenId = 'synthetic-token-'.bin2hex(random_bytes(4));
        DB::table('oauth_access_tokens')->insert([
            'id' => $tokenId, 'user_id' => $user->id, 'client_id' => $client->id,
            'scopes' => '[]', 'revoked' => false, 'credential_version' => (int) $user->credential_version,
        ]);
        $user->withAccessToken(new AccessToken(['oauth_scopes' => ['identity:read'], 'oauth_access_token_id' => $tokenId,
            'oauth_client_id' => $client->id, 'oauth_user_id' => (string) $user->id]));
        $request = Request::create('/api/oauth/user');
        $request->setUserResolver(fn (): User => $user);

        return app(OAuthUserController::class)($request)->getData(true);
    }

    private function request(User $actor): Request
    {
        $request = Request::create('/api/admin/users', 'DELETE');
        $request->setUserResolver(fn (): User => $actor);

        return $request;
    }

    private function recent(User $actor): static
    {
        return $this->actingAs($actor)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $actor->credential_version,
            RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $actor->id, 'authenticated_at' => now()->timestamp],
        ]);
    }
}
