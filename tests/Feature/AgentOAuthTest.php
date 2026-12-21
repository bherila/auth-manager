<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\AgentCredentials;
use DateTimeInterface;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\Concerns\IssuesAgentTokens;
use Tests\TestCase;

final class AgentOAuthTest extends TestCase
{
    use IssuesAgentTokens, RefreshDatabase;

    public function test_agent_grant_is_scoped_to_one_app_and_renews_after_access_expiry(): void
    {
        $this->getJson('/.well-known/oauth-authorization-server')->assertOk()->assertJsonPath('jwks_uri', self::ISSUER.'/.well-known/jwks.json');
        $key = $this->getJson('/.well-known/jwks.json')->assertOk()->json('keys.0');
        $code = $this->code();
        $this->exchange($code, ['code_verifier' => Str::random(64)])->assertBadRequest();
        $tokens = $this->exchange($code)->assertOk()->assertJsonPath('expires_in', 300)->json();
        $claims = JWT::decode($tokens['access_token'], JWK::parseKey($key));
        $this->assertSame(self::RESOURCE, $claims->aud);
        $this->assertSame(self::ISSUER, $claims->iss);
        $this->assertSame('mcp:use', $claims->scope);
        $this->assertSame('OpaqueSubjectA', $claims->sub);
        $this->assertDatabaseHas('api_agents', ['id' => $this->client, 'user_id' => $this->owner->id]);
        $this->travel(31)->minutes();
        $this->renew($tokens, ['resource' => self::ISSUER])->assertBadRequest();
        $this->renew($tokens, ['scope' => 'identity:read'])->assertBadRequest();
        $new = $this->renew($tokens)->assertOk()->json();
        $this->assertNotSame($tokens['refresh_token'], $new['refresh_token']);
        $this->renew($tokens)->assertBadRequest();
        $this->renew($new)->assertBadRequest();
        $this->assertDatabaseCount('api_grants', 0);
    }

    public function test_untrusted_redirects_wrong_scopes_and_denial_issue_no_code(): void
    {
        $this->browser();
        foreach ([
            ['redirect_uri' => self::CALLBACK.'x'], ['code_challenge_method' => 'plain'],
            ['scope' => 'identity:read'], ['resource' => self::ISSUER.'/elsewhere'],
        ] as $changes) {
            $this->get($this->authorize($changes))->assertBadRequest()->assertHeaderMissing('Location');
        }
        $nonce = $this->consent();
        $response = $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'deny'])->assertStatus(303);
        $this->assertStringContainsString('error=access_denied', $response->headers->get('Location'));
        $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'approve'])->assertForbidden();
        $this->assertDatabaseCount('api_grants', 0);
    }

    public function test_outage_preserves_the_refresh_token_and_generation_change_ends_the_grant(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        config(['auth-manager.api_catalog.apis.records.enabled' => false]);
        $this->renew($tokens)->assertStatus(503)->assertHeader('Retry-After', '60');
        config(['auth-manager.api_catalog.apis.records.enabled' => true]);
        $renewed = $this->renew($tokens)->assertOk()->json();
        $this->owner->increment('credential_version');
        $this->renew($renewed)->assertBadRequest();
        $this->assertDatabaseCount('api_grants', 0);
    }

    public function test_per_user_binding_and_browser_revocation(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        $id = ApiGrant::sole()->id;
        $this->get('/oauth/agents/connections')->assertOk()->assertSee('My agent')->assertSee('Records')->assertSee('Read file metadata');
        $owner = $this->owner;
        $this->owner = User::factory()->create(['user_role' => 'user']);
        $nonce = $this->browser()->get($this->authorize())->assertForbidden()->assertSee('belongs to another account')
            ->assertDontSee($owner->email)->viewData('nonce');
        $this->assertStringContainsString('error=access_denied', $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'deny'])
            ->assertStatus(303)->headers->get('Location'));
        $nonce = $this->browser()->get($this->authorize())->viewData('nonce');
        $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'approve'])->assertForbidden();
        $this->assertDatabaseCount('api_grants', 1);
        $this->post('/oauth/agents/connections/'.$id.'/revoke')->assertStatus(303);
        $tokens = $this->renew($tokens)->assertOk()->json();
        $this->owner = $owner;
        $this->browser()->post('/oauth/agents/connections/'.$id.'/revoke')->assertStatus(303);
        $this->renew($tokens)->assertBadRequest();
    }

    public function test_code_replay_and_absolute_expiry(): void
    {
        $code = $this->code();
        $tokens = $this->exchange($code)->assertOk()->json();
        $this->exchange($code)->assertBadRequest();
        $this->renew($tokens)->assertBadRequest();

        $tokens = $this->exchange($this->code())->assertOk()->json();
        for ($i = 0; $i < 4; $i++) {
            $this->travel(22)->days();
            $tokens = $this->renew($tokens)->assertOk()->json();
        }
        $this->travel(3)->days();
        $this->renew($tokens)->assertBadRequest();
    }

    public function test_a_person_at_the_registration_limit_is_told_before_consent(): void
    {
        $this->exchange($this->code())->assertOk();
        $own = $this->client;
        for ($i = 1; $i < AgentCredentials::REGISTRATION_LIMIT; $i++) {
            $extra = $this->registration($this->owner->id, now());
        }
        $this->client = $this->register();
        $nonce = $this->browser()->get($this->authorize())->assertForbidden()->assertSee('already has 25 registered clients')
            ->assertSee('href="'.route('auth-manager.agents.connections').'"', false)->viewData('nonce');
        $this->assertStringContainsString('error=access_denied', $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'deny'])
            ->assertStatus(303)->headers->get('Location'));

        // A registration they already own still connects, and forgetting one makes room.
        $new = $this->client;
        $this->client = $own;
        $this->exchange($this->code())->assertOk();
        $this->client = $new;
        $this->browser()->post('/oauth/agents/registrations/'.$extra.'/forget')->assertStatus(303);
        $this->exchange($this->code())->assertOk();
    }

    public function test_idle_registrations_are_pruned_and_audited_in_batches(): void
    {
        $this->exchange($this->code())->assertOk();
        DB::table('api_agents')->where('id', $this->client)->update(['updated_at' => now()->subDays(31)]);
        $recent = $this->registration($this->owner->id, now()->subDays(29));
        $idle = [];
        for ($i = 0; $i < 501; $i++) {
            $idle[] = $this->registration($this->owner->id, now()->subDays(31));
        }
        // Never owned, so nobody's connection ended.
        $this->registration(null, now()->subDays(2));

        DB::enableQueryLog();
        AgentCredentials::prune();
        $this->assertLessThan(30, count(DB::getQueryLog()));
        DB::disableQueryLog();

        $this->assertEqualsCanonicalizing([$this->client, $recent], DB::table('api_agents')->pluck('id')->all());
        $events = AuthAuditLog::where('event', AgentCredentials::PRUNED_EVENT)->get();
        $this->assertEqualsCanonicalizing($idle, $events->pluck('metadata.client_id')->all());
        $this->assertSame([(int) $this->owner->id], $events->pluck('user_id')->map(fn ($id) => (int) $id)->unique()->all());
        $this->assertNotNull($events->first()->created_at);

        AgentCredentials::prune();
        $this->assertSame(501, AuthAuditLog::where('event', AgentCredentials::PRUNED_EVENT)->count());
    }

    private function registration(?int $owner, DateTimeInterface $at): string
    {
        DB::table('api_agents')->insert([
            'id' => $id = (string) Str::uuid(), 'name' => 'Other agent', 'redirect_uris' => '[]', 'user_id' => $owner,
            'created_at' => $at, 'updated_at' => $at,
        ]);

        return $id;
    }
}
