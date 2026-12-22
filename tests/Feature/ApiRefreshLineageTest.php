<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\ApiAuthorization\AgentCredentials;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Str;
use Tests\Concerns\IssuesAgentTokens;
use Tests\TestCase;

/** Refresh rules for API grants (docs/api-authorization.md, section 2, "Refresh tokens"). */
final class ApiRefreshLineageTest extends TestCase
{
    use IssuesAgentTokens, RefreshDatabase;

    public function test_reusing_a_rotated_refresh_token_revokes_only_its_own_lineage_and_is_audited(): void
    {
        $first = $this->exchange($this->code())->assertOk()->json();
        $other = $this->exchange($this->code())->assertOk()->json();
        $rotated = $this->renew($first)->assertOk()->json();
        $this->assertDatabaseCount('api_refreshes', 3);

        // The spent token ends the lineage it belongs to, including the token rotated from it.
        $this->renew($first)->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
        $this->renew($rotated)->assertBadRequest();
        $this->renew($other)->assertOk();
        $this->assertDatabaseCount('api_grants', 1);

        $audit = AuthAuditLog::where('event', AgentCredentials::REUSE_EVENT)->sole();
        $this->assertSame('refresh_token', $audit->reason);
        $this->assertFalse((bool) $audit->succeeded);
        $this->assertSame(['client_id' => $this->client, 'api' => 'records'], $audit->metadata);
    }

    public function test_naming_other_scopes_does_not_hide_a_replay(): void
    {
        $first = $this->exchange($this->code())->assertOk()->json();
        $rotated = $this->renew($first)->assertOk()->json();
        // On the current token it is only a bad request.
        $this->renew($rotated, ['scope' => 'records:write'])->assertBadRequest()->assertJsonPath('error', 'invalid_scope');
        $this->assertDatabaseCount('api_grants', 1);

        $this->renew($first, ['scope' => 'records:write'])->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
        $this->assertDatabaseCount('api_grants', 0);
        $this->assertDatabaseHas('auth_audit_log', ['event' => AgentCredentials::REUSE_EVENT]);
    }

    public function test_replaying_a_code_revokes_the_lineage_it_started(): void
    {
        $code = $this->code();
        $tokens = $this->exchange($code)->assertOk()->json();
        $this->exchange($code)->assertBadRequest();
        $this->renew($tokens)->assertBadRequest();
        $this->assertSame('authorization_code', AuthAuditLog::where('event', AgentCredentials::REUSE_EVENT)->sole()->reason);
    }

    public function test_a_suspended_account_or_paused_application_refuses_without_consuming_the_token(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();

        $this->owner->forceFill(['disabled_at' => now()])->save();
        $this->renew($tokens)->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
        $this->owner->forceFill(['disabled_at' => null])->save();
        $tokens = $this->renew($tokens)->assertOk()->json();

        RegisteredApplication::where('key', 'records')->update(['enabled' => false]);
        $this->renew($tokens)->assertBadRequest();
        $this->renew($tokens)->assertBadRequest();
        RegisteredApplication::where('key', 'records')->update(['enabled' => true]);
        $this->renew($tokens)->assertOk();
        $this->assertDatabaseCount('api_grants', 1);
        $this->assertDatabaseMissing('auth_audit_log', ['event' => AgentCredentials::REUSE_EVENT]);
    }

    public function test_a_changed_generation_or_recovery_ends_the_lineage(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        $this->owner->increment('credential_version');
        $this->renew($tokens)->assertBadRequest();
        $this->assertDatabaseCount('api_grants', 0);
        $this->assertDatabaseMissing('auth_audit_log', ['event' => AgentCredentials::REUSE_EVENT]);
    }

    public function test_each_api_sets_its_own_idle_and_absolute_limits(): void
    {
        $catalog = config('auth-manager.api_catalog');
        $api = $this->connectionApi('records', self::RESOURCE);
        $api['policy'] += ['refresh_idle' => 'P2D', 'refresh_absolute' => 'P5D'];
        config(['auth-manager.api_catalog' => $this->agentCatalog(['records' => $api])]);

        $tokens = $this->exchange($this->code())->assertOk()->json();
        $this->travel(3)->days();
        $this->renew($tokens)->assertBadRequest();

        $tokens = $this->exchange($this->code())->assertOk()->json();
        // Renewing just inside the idle window keeps it going until the absolute limit.
        for ($i = 0; $i < 2; $i++) {
            $this->travel(2 * 1440 - 1)->minutes();
            $tokens = $this->renew($tokens)->assertOk()->json();
        }
        $this->travel(1445)->minutes();
        $this->renew($tokens)->assertBadRequest();
        config(['auth-manager.api_catalog' => $catalog]);
    }

    public function test_tokens_from_outside_the_lineage_records_are_never_adopted(): void
    {
        // Passport refresh tokens are retired, not given a lineage: their format is refused outright.
        $this->renew(['refresh_token' => 'def50200'.Str::random(400)])->assertBadRequest()->assertJsonPath('error', 'invalid_request');
        // A token of the right shape but no recorded lineage is unknown.
        foreach (['api_renew_'.Str::random(64), Str::random(74)] as $token) {
            $this->renew(['refresh_token' => $token])->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
        }
        $this->assertDatabaseCount('api_grants', 0);
        $this->assertSame(0, ApiGrant::count());
    }
}
