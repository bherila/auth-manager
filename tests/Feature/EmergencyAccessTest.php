<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\EmergencyAccessDesignation;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\FederationAudit;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

/**
 * The emergency-access administrator designation (docs/federation.md, "Emergency access"). Issue
 * #228, phase 1: A18, and the lockout guard a `required` rule relies on. Synthetic data only.
 */
class EmergencyAccessTest extends TestCase
{
    use RefreshDatabase;

    public function test_a18_designating_and_removing_require_recent_authentication_and_are_audited(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $other = User::factory()->create(['user_role' => 'admin']);
        $this->actingAs($admin)->withSession([EnsureCredentialVersion::SESSION_KEY => 0])->putJson($this->url($other))->assertForbidden();
        $this->assertSame(0, EmergencyAccessDesignation::query()->count());

        $this->recent($admin)->putJson($this->url($other))->assertOk()->assertJsonPath('emergency_access', true);
        // Designating again changes and records nothing.
        $this->recent($admin)->putJson($this->url($other))->assertOk();
        $this->assertSame($admin->id, EmergencyAccessDesignation::query()->sole()->designated_by);
        $this->recent($admin)->getJson("/api/admin/users/{$other->id}")->assertJsonPath('user.emergency_access', true);
        $this->recent($admin)->getJson('/api/admin/emergency-access')->assertOk()
            ->assertJsonPath('designations.0.user.id', $other->id)
            ->assertJsonPath('designations.0.can_sign_in_locally', true)
            ->assertJsonPath('required_rule_exists', false);

        $this->flushSession()->actingAs($admin)->withSession([EnsureCredentialVersion::SESSION_KEY => 0])->deleteJson($this->url($other))->assertForbidden();
        $this->recent($admin)->deleteJson($this->url($other))->assertOk()->assertJsonPath('emergency_access', false);
        $this->assertSame(0, EmergencyAccessDesignation::query()->count());

        $rows = AuthAuditLog::query()->orderBy('id')->get();
        $this->assertSame([FederationAudit::EVENT_EMERGENCY_DESIGNATED, FederationAudit::EVENT_EMERGENCY_REMOVED], $rows->pluck('event')->all());
        $this->assertSame([$admin->id, $admin->id], $rows->pluck('acting_user_id')->all());
        $this->assertSame([$other->id, $other->id], $rows->pluck('user_id')->all());
        $this->assertSame(['changed_fields' => ['emergency_access']], $rows[0]->metadata);
    }

    public function test_only_an_active_provider_administrator_can_be_designated(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        foreach ([['user_role' => 'user'], ['user_role' => 'admin', 'disabled_at' => now()]] as $attributes) {
            $target = User::factory()->create($attributes);
            $this->recent($admin)->putJson($this->url($target))->assertUnprocessable()->assertJsonValidationErrors('user');
        }
        $this->recent(User::factory()->create())->putJson($this->url($admin))->assertForbidden();
        $this->assertSame(0, EmergencyAccessDesignation::query()->count());
    }

    public function test_a18_a_designated_account_stays_local_only(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $linked = User::factory()->create(['user_role' => 'admin']);
        $provider = $this->provider();
        DB::table('linked_identities')->insert([
            'user_id' => $linked->id, 'identity_provider_id' => $provider->id, 'issuer' => $provider->issuer, 'upstream_subject' => 'UpstreamOne',
            'linked_by' => 'admin', 'linked_at' => now(), 'verification_source' => 'administrator', 'created_at' => now(), 'updated_at' => now(),
        ]);
        $this->recent($admin)->putJson($this->url($linked))->assertUnprocessable()->assertJsonValidationErrors('user');
        $this->assertSame(0, EmergencyAccessDesignation::query()->count());
    }

    public function test_a18_the_last_local_emergency_administrator_cannot_be_removed_disabled_demoted_or_deleted_while_a_rule_is_required(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $emergency = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->putJson($this->url($emergency))->assertOk();
        // No rule can be saved as required in this release; one written directly stands in for a later release's.
        $rule = new SignInRule;
        $rule->forceFill(['identity_provider_id' => $this->provider()->id, 'enabled' => true, 'mode' => 'required', 'upstream_prompt' => 'confirm',
            'fallback_mode' => 'never', 'fallback_methods' => [], 'refresh_window_days' => 7])->save();

        $this->recent($admin)->deleteJson($this->url($emergency))->assertUnprocessable()->assertJsonValidationErrors('user');
        $this->recent($admin)->postJson("/api/admin/users/{$emergency->id}/disable", ['expected_revision' => app(ProviderAdministrators::class)->revision($emergency->fresh())])
            ->assertUnprocessable()->assertJsonValidationErrors('user');
        $this->recent($admin)->putJson("/api/admin/users/{$emergency->id}/provider-administrator", ['administrator' => false, 'expected_revision' => app(ProviderAdministrators::class)->revision($emergency->fresh())])
            ->assertUnprocessable()->assertJsonValidationErrors('user');
        $this->recent($admin)->deleteJson("/api/admin/users/{$emergency->id}", ['expected_revision' => app(ProviderAdministrators::class)->revision($emergency->fresh())])
            ->assertUnprocessable()->assertJsonValidationErrors('user');
        $this->assertTrue($emergency->fresh()->canLogin());
        $this->assertSame(1, EmergencyAccessDesignation::query()->count());

        // With a second designated administrator, either one may go.
        $second = User::factory()->create(['user_role' => 'admin']);
        $this->recent($admin)->putJson($this->url($second))->assertOk();
        $this->recent($admin)->deleteJson($this->url($emergency))->assertOk();
        $this->assertSame([$second->id], EmergencyAccessDesignation::query()->pluck('user_id')->all());

        // Without a required rule the designation does not hold anyone in place.
        $rule->delete();
        $this->recent($admin)->deleteJson($this->url($second))->assertOk();
    }

    private function provider(): IdentityProvider
    {
        $provider = new IdentityProvider;
        $provider->forceFill(['key' => 'family', 'display_name' => 'Family instance', 'type' => 'auth_manager', 'issuer' => 'https://family-id.example.test',
            'client_id' => 'synthetic-client', 'enabled' => true, 'callback_issuer_policy' => 'required'])->save();

        return $provider;
    }

    private function url(User $user): string
    {
        return "/api/admin/users/{$user->id}/emergency-access";
    }

    private function recent(User $actor): static
    {
        return $this->actingAs($actor)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $actor->credential_version,
            RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $actor->id, 'authenticated_at' => now()->timestamp],
        ]);
    }
}
