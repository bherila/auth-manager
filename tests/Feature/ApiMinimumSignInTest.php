<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\AgentCredentials;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\MinimumSignIn;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Tests\Concerns\IssuesAgentTokens;
use Tests\TestCase;

/** An application's minimum sign-in, for API connections and personal tokens (docs/minimum-sign-in.md). */
final class ApiMinimumSignInTest extends TestCase
{
    use IssuesAgentTokens, RefreshDatabase, RequiresFederatedSignIn;

    private const REST = 'https://app.example.test/api';

    public function test_connecting_needs_the_level_even_with_a_consent_already_given(): void
    {
        $this->passkey();
        $this->exchange($this->code())->assertOk();
        $this->minimum('mfa');

        $this->browser()->get($this->authorize())->assertRedirect('/login');
        $this->signedIn(AuthenticationRequirement::ACR_MFA)->get($this->authorize())->assertStatus(303);
        $this->minimum('phishing-resistant');
        PasskeyCredential::query()->delete();
        $this->flushSession();
        $this->signedIn(AuthenticationRequirement::ACR_MFA)->get($this->authorize())->assertForbidden()
            ->assertSee('Records')->assertSee('Your account has no passkey yet.');
        // Pages that authorize nothing ask for nothing more.
        $this->browser()->get('/oauth/agents/connections')->assertOk();
        $this->browser()->get('/settings/api-tokens')->assertOk();
    }

    public function test_an_approval_or_code_from_before_the_level_was_raised_starts_no_connection(): void
    {
        $nonce = $this->consent();
        $code = $this->code();
        $this->minimum('mfa');

        $this->browser()->get($this->authorize());
        $this->exchange($code)->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
        $this->assertDatabaseCount('api_grants', 0);

        $this->minimum(null);
        $nonce = $this->browser()->get($this->authorize(['prompt' => 'consent']))->assertOk()->viewData('nonce');
        $this->minimum('mfa');
        $this->post('/oauth/agents/authorize', ['nonce' => $nonce, 'decision' => 'approve'])->assertForbidden();
        $this->assertDatabaseCount('api_grants', 0);
    }

    public function test_by_default_a_connection_keeps_refreshing_and_its_tokens_keep_the_original_sign_in(): void
    {
        $tokens = $this->exchange($this->code())->assertOk()->json();
        $recorded = ApiGrant::sole()->authentication;
        $this->save('mfa')->assertJsonPath('affected.mfa', 1)->assertJsonPath('ending', 0);

        $this->travel(1)->hours();
        $tokens = $this->renew($tokens)->assertOk()->json();
        $claims = json_decode(base64_decode(strtr(explode('.', $tokens['access_token'])[1], '-_', '+/')), true);

        $this->assertSame($recorded, ApiGrant::sole()->authentication);
        $this->assertSame([$recorded['auth_time'], ['pwd'], 'single'], [$claims['auth_time'], $claims['amr'], $claims['acr']]);
        $this->assertSame(1, AuthAuditLog::query()->where('event', MinimumSignIn::SET_EVENT)->sole()->metadata['affected_connections']);
    }

    public function test_stopping_ends_a_weaker_connection_at_its_next_refresh_and_leaves_a_stronger_one(): void
    {
        $this->introspectionCredentials(['records']);
        $weak = $this->exchange($this->code())->assertOk()->json();
        $strongClient = $this->register();
        $weakClient = $this->client;
        $this->client = $strongClient;
        $response = $this->signedIn(AuthenticationRequirement::ACR_PHISHING_RESISTANT)->get($this->authorize())->assertOk();
        $url = $this->post('/oauth/agents/authorize', ['nonce' => $response->viewData('nonce'), 'decision' => 'approve'])->headers->get('Location');
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $strong = $this->exchange($query['code'])->assertOk()->json();

        $this->save('phishing-resistant', 'stop')->assertJsonPath('ending', 1)->assertJsonPath('affected.phishing-resistant', 0);
        // An access token already issued lasts until it expires.
        $this->introspect($weak['access_token'])->assertJsonPath('active', true);

        $this->renew($strong)->assertOk();
        $this->client = $weakClient;
        $this->renew($weak)->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
        $this->introspect($weak['access_token'])->assertExactJson(['active' => false]);
        $audit = AuthAuditLog::query()->where('event', MinimumSignIn::STOPPED_EVENT)->sole();
        $this->assertEquals(['client_id' => $weakClient, 'application_key' => 'records', 'api' => 'records'], $audit->metadata);
        $this->assertDatabaseCount('api_grants', 1);
        $this->assertDatabaseMissing('auth_audit_log', ['event' => AgentCredentials::REUSE_EVENT]);
    }

    public function test_another_application_s_connections_are_neither_counted_nor_stopped(): void
    {
        RegisteredApplication::create(['key' => 'billing', 'name' => 'Billing', 'launch_url' => 'https://billing.example.test', 'enabled' => true]);
        $tokens = $this->exchange($this->code())->assertOk()->json();

        $this->save('mfa', 'stop', 'billing')->assertOk()->assertJsonPath('ending', 0);

        $this->renew($tokens)->assertOk();
    }

    public function test_a_personal_token_needs_the_level_when_created_and_existing_ones_are_left_to_expire(): void
    {
        $this->offerPersonalTokens();
        $this->introspectionCredentials(['records']);
        $input = ['name' => 'Export', 'api' => 'records', 'scopes' => ['records:read'], 'lifetime' => 'P30D'];
        $response = $this->browser()->post('/settings/api-tokens', $input)->assertCreated();
        preg_match('/data-token>(amp_[A-Za-z0-9]{48})</', $response->getContent(), $match);

        $this->save('phishing-resistant', 'stop')->assertJsonPath('personal_tokens', 1)->assertJsonPath('ending', 0);

        $this->introspect($match[1])->assertJsonPath('active', true);
        $this->browser()->get('/settings/api-tokens')->assertOk()->assertSee('Records ·')->assertSee('add a passkey')->assertDontSee('name="api"', false);
        $this->browser()->post('/settings/api-tokens', $input)->assertStatus(422)->assertSee('needs a stronger sign-in');
        $this->browser()->get('/settings/api-tokens', ['Accept-Language' => 'fr'])
            ->assertSeeText('Pour créer un jeton pour Records, commencez par ajouter une clé d’accès, puis connectez-vous avec.');
        $this->assertDatabaseCount('api_personal_tokens', 1);

        $this->passkey();
        $this->browser()->get('/settings/api-tokens')->assertSee('sign in with your passkey')->assertSee(rawurlencode(AuthenticationRequirement::ACR_PHISHING_RESISTANT), false);
        $this->signedIn(AuthenticationRequirement::ACR_PHISHING_RESISTANT)->post('/settings/api-tokens', $input)->assertCreated();
    }

    public function test_a_person_who_must_use_their_organization_steps_up_with_the_passkey_their_rule_allows(): void
    {
        [$provider, $rule, $link] = $this->requireFederation($this->owner);
        $rule->forceFill(['fallback_mode' => 'always', 'fallback_methods' => ['passkey']])->save();
        $link->forceFill(['window_renewed_at' => now()])->save();
        $this->passkey();
        $this->minimum('phishing-resistant');
        $this->offerPersonalTokens();
        $upstream = ['method' => 'upstream', 'user' => (int) $this->owner->id, 'provider' => (int) $provider->id];
        $page = $this->browser()->withSession([FederationPolicy::SESSION => $upstream])->get('/settings/api-tokens')->assertOk()->getContent();
        $this->assertSame(1, preg_match('/href="([^"]+)"[^>]*>sign in with your passkey</', $page, $link));

        // The organization's sign-in is one factor, so going there again could never be enough.
        $stepUp = html_entity_decode($link[1]);
        $this->get($stepUp)->assertRedirect('/login');
        $this->get('/login')->assertOk()->assertSee('id="passkey-login-mount"', false);
        $this->signedIn(AuthenticationRequirement::ACR_PHISHING_RESISTANT)->withSession([FederationPolicy::SESSION => [
            'method' => 'passkey', 'stamp' => app(FederationPolicy::class)->stamp($this->owner, $rule->fresh()),
        ]])->get($stepUp)->assertOk()->assertSee('name="api"', false);
    }

    public function test_the_counts_leave_out_what_a_restore_a_reset_or_a_shorter_limit_already_ends(): void
    {
        $this->offerPersonalTokens();
        $this->exchange($this->code())->assertOk();
        $this->browser()->post('/settings/api-tokens', ['name' => 'Export', 'api' => 'records', 'scopes' => ['records:read'], 'lifetime' => 'P30D'])->assertCreated();
        $application = RegisteredApplication::where('key', 'records')->sole();
        $counts = fn (): array => [app(MinimumSignIn::class)->affected($application, 'mfa'), app(MinimumSignIn::class)->personalTokens($application)];
        $this->assertSame([1, 1], $counts());

        config(['auth-manager.recovery.epoch' => 2]);
        $this->assertSame([0, 0], $counts());
        config(['auth-manager.recovery.epoch' => 1]);

        $this->owner->increment('credential_version');
        $this->assertSame([0, 0], $counts());
        $this->owner->decrement('credential_version');

        $this->travel(2)->minutes();
        config(['auth-manager.api_catalog.apis.records.lifetimes.absolute' => 60]);
        $this->assertSame([0, 1], $counts());
    }

    private function offerPersonalTokens(): void
    {
        $records = $this->connectionApi('records', self::RESOURCE);
        $records['resources']['rest'] = ['identifier' => self::REST, 'scopes' => ['records:read']];
        $records['scopes'] += ['records:read' => ['description' => 'Read records']];
        $records['policy']['personal_tokens'] = ['enabled' => true, 'resource' => 'rest', 'lifetimes' => ['P30D']];
        config(['auth-manager.api_catalog' => $this->agentCatalog(['records' => $records])]);
    }

    private function minimum(?string $level): void
    {
        RegisteredApplication::where('key', 'records')->update(['minimum_sign_in' => $level]);
    }

    private function passkey(): void
    {
        PasskeyCredential::query()->create(['user_id' => $this->owner->id, 'credential_id' => Str::random(8), 'public_key' => 'synthetic', 'counter' => 0]);
    }

    private function signedIn(string $acr): static
    {
        return $this->actingAs($this->owner)->withSession([AuthenticationContext::SESSION_KEY => [
            'user_id' => (string) $this->owner->id, 'auth_time' => now()->timestamp, 'amr' => ['swk'], 'acr' => $acr,
        ]]);
    }

    private function save(?string $level, string $existing = 'keep', string $application = 'records'): TestResponse
    {
        Auth::forgetGuards();
        $this->flushSession();
        $response = $this->actingAs(User::query()->where('user_role', 'admin')->first() ?? User::factory()->create(['user_role' => 'admin']))
            ->putJson("/api/admin/applications/{$application}/minimum-sign-in", ['level' => $level, 'existing' => $existing])->assertOk();
        $this->flushSession();
        Auth::forgetGuards();

        return $response;
    }
}
