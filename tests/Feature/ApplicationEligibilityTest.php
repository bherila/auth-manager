<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\OAuth\Api\ApiCatalogFragment;
use BWH\AuthManager\Models\ApiConsent;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\ApiPersonalToken;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\AgentCredentials;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Testing\TestResponse;
use Tests\Concerns\AnswersEligibility;
use Tests\Concerns\IssuesAgentTokens;
use Tests\TestCase;

/** `user_access: application` (docs/api-authorization.md, section 3, "Application-owned eligibility"). */
final class ApplicationEligibilityTest extends TestCase
{
    use AnswersEligibility, RefreshDatabase;
    use IssuesAgentTokens { setUp as agentSetUp; }

    private const ALL = ['mcp:use', 'records:read', 'records:write'];

    private const REST = 'https://app.example.test/api';

    protected function setUp(): void
    {
        $this->agentSetUp();
        $this->connectEligibility();
        $api = $this->connectionApi('records', self::RESOURCE);
        $api['name'] = 'Records API';
        $api['resources']['mcp']['scopes'] = self::ALL;
        $api['resources']['rest'] = ['identifier' => self::REST, 'scopes' => ['records:read', 'records:write']];
        $api['scopes'] += [
            'records:read' => ['description' => 'Read your records'],
            'records:write' => ['description' => 'Change your records', 'sensitive' => true],
        ];
        $api['policy'] = [...$api['policy'], 'user_access' => 'application',
            'personal_tokens' => ['enabled' => true, 'resource' => 'rest', 'lifetimes' => ['P30D']]];
        $api['fragment'] = ['sha256' => ApiCatalogFragment::digest($api)];
        config(['auth-manager.api_catalog' => $this->agentCatalog(['records' => $api])]);
        $this->introspectionCredentials(['records']);
    }

    private function screen(array $changes = []): TestResponse
    {
        return $this->browser()->get($this->authorize(['scope' => implode(' ', self::ALL), ...$changes]));
    }

    private function decide(string $nonce, string $decision = 'approve'): TestResponse
    {
        return $this->browser()->post('/oauth/agents/authorize', compact('nonce', 'decision'));
    }

    /** @return array<string, mixed> tokens for every scope, with the questions so far forgotten */
    private function connect(): array
    {
        $tokens = $this->exchange($this->code(['scope' => implode(' ', self::ALL)]))->assertOk()->json();
        $this->questions();

        return $tokens;
    }

    /** @return array<string, string> the query the client gets back */
    private function returned(TestResponse $response): array
    {
        $url = $response->assertStatus(303)->headers->get('Location');
        $this->assertStringStartsWith(self::CALLBACK.'&', $url);
        parse_str(parse_url($url, PHP_URL_QUERY), $query);

        return $query;
    }

    private function unavailable(TestResponse $response): TestResponse
    {
        return $response->assertStatus(503)->assertHeader('Retry-After', '60');
    }

    public function test_a_full_allowance_is_consent_as_usual_asked_on_the_screen_and_again_on_approval(): void
    {
        $this->getJson('/.well-known/oauth-authorization-server')->assertJsonPath('scopes_supported', self::ALL);
        // No sign-in grant to the application is needed: the application decides.
        $screen = $this->screen()->assertOk()->assertSee('Change your records')->assertDontSee('data-withheld', false);
        $this->assertSame([self::ALL], $this->questions());
        $code = $this->returned($this->decide($screen->viewData('nonce')))['code'];
        $this->assertSame([self::ALL], $this->questions());

        // The exchange right after does not ask.
        $this->exchange($code)->assertOk()->assertJsonPath('scope', implode(' ', self::ALL));
        $this->assertSame([], $this->questions());
        // An existing consent does not replace the question.
        $this->screen()->assertStatus(303);
        $this->assertSame([self::ALL], $this->questions());
    }

    public function test_a_partial_allowance_offers_the_subset_and_says_so(): void
    {
        $this->allowed = ['mcp:use', 'records:read'];
        $screen = $this->screen()->assertOk()->assertSee('data-withheld', false)->assertSee('does not allow your account the rest')
            ->assertSee('Read your records')->assertDontSee('Change your records');
        $code = $this->returned($this->decide($screen->viewData('nonce')))['code'];
        $this->assertSame([self::ALL, $this->allowed], $this->questions());
        $this->assertSame($this->allowed, ApiConsent::sole()->scopes);
        $this->exchange($code)->assertOk()->assertJsonPath('scope', 'mcp:use records:read');

        // A consent that covers the subset, given when the application allowed more, is enough for it.
        $this->allowed = null;
        $this->connect();
        $this->allowed = ['mcp:use'];
        $code = $this->returned($this->screen())['code'];
        $this->exchange($code)->assertOk()->assertJsonPath('scope', 'mcp:use');
    }

    public function test_a_refusal_shows_the_providers_own_page_and_returns_access_denied(): void
    {
        foreach ([
            'not_provisioned' => 'You don\'t have an account in Records yet.',
            'not_permitted' => 'Your account does not have access to Records API in Records.',
            'suspended' => 'Your account in Records is suspended.',
        ] as $reason => $copy) {
            // Nothing at all, or without the scope the resource requires.
            foreach ([[], ['records:read', 'records:write']] as $allowed) {
                [$this->allowed, $this->reason] = [$allowed, $reason];
                $page = $this->screen()->assertForbidden()->assertHeader('X-Frame-Options', 'DENY')
                    ->assertHeader('Cache-Control', 'no-store, private')
                    ->assertSee($copy)->assertSee('Ask its administrator.')->assertDontSee('value="approve"', false);
            }
        }
        $this->assertCount(6, $this->questions());
        $this->assertSame(['error' => 'access_denied', 'iss' => self::ISSUER, 'state' => 'abc&123'],
            array_diff_key($this->returned($this->decide($page->viewData('nonce'), 'deny')), ['app' => '']));
        $this->assertSame([], $this->questions(), 'Returning asks nothing.');

        // The button is bound to this session and used once, and its nonce never approves.
        $this->decide($page->viewData('nonce'), 'deny')->assertForbidden();
        $nonce = $this->screen()->viewData('nonce');
        $this->allowed = null;
        $this->decide($nonce)->assertForbidden();
        $this->assertDatabaseCount('api_consents', 0);
        $this->assertDatabaseCount('api_grants', 0);
    }

    public function test_no_usable_answer_at_authorize_is_a_temporary_page_not_a_refusal(): void
    {
        $this->connect();
        foreach ([
            static fn () => Http::response([], 403), static fn () => Http::response('not json'),
            static fn (array $answer) => Http::response([...$answer, 'nonce' => str_repeat('a', 64)]),
            static fn () => throw new ConnectionException('synthetic timeout'),
        ] as $respond) {
            $this->respond = $respond;
            // Not even where an earlier consent covers the request.
            $this->unavailable($this->screen())->assertSee('Temporarily unavailable')->assertDontSee('name="decision"', false);
        }
        $this->assertDatabaseCount('api_grants', 1);
        $this->respond = null;
        $this->screen()->assertStatus(303);
    }

    public function test_approval_asks_again_because_the_screen_may_be_old(): void
    {
        $nonce = $this->screen()->assertOk()->viewData('nonce');
        $this->allowed = ['mcp:use'];
        $again = $this->decide($nonce)->assertOk()->assertSee('data-withheld', false)->assertDontSee('Read your records');
        $this->assertDatabaseCount('api_consents', 0);
        $this->decide($nonce)->assertForbidden();

        // While the application is down nothing is decided, and the same approval works afterwards.
        $nonce = $this->screen()->viewData('nonce');
        $this->applicationDown();
        $this->unavailable($this->decide($nonce))->assertSee('Temporarily unavailable');
        $this->assertDatabaseCount('api_consents', 0);
        $this->respond = null;
        $this->returned($this->decide($nonce));
        $this->assertSame(['mcp:use'], ApiConsent::sole()->scopes);

        ApiConsent::query()->delete();
        $nonce = $this->screen()->viewData('nonce');
        $this->allowed = [];
        $page = $this->decide($nonce)->assertForbidden()->assertSee('Your account does not have access');
        $this->assertSame('access_denied', $this->returned($this->decide($page->viewData('nonce'), 'deny'))['error']);
        $this->assertDatabaseCount('api_consents', 0);

        // Cancelling asks nothing, even while the application is down.
        $this->allowed = null;
        $nonce = $this->screen()->viewData('nonce');
        $this->questions();
        $this->applicationDown();
        $this->assertSame('access_denied', $this->returned($this->decide($nonce, 'deny'))['error']);
        $this->assertSame([], $this->questions());
    }

    public function test_a_refresh_asks_outside_the_transaction_and_narrowing_never_widens(): void
    {
        $tokens = $this->renew($this->connect())->assertOk()->assertJsonPath('scope', implode(' ', self::ALL))->json();
        $this->assertSame([1], array_column($this->asked, 'transactions'), 'Only the test itself holds a transaction.');
        $this->assertSame([self::ALL], $this->questions());

        $this->allowed = ['mcp:use', 'records:read'];
        $narrowed = $this->renew($tokens)->assertOk()->assertJsonPath('scope', 'mcp:use records:read')->json();
        $this->assertSame($this->allowed, ApiGrant::sole()->scopes);
        $this->introspect($narrowed['access_token'])->assertJsonPath('active', true)->assertJsonPath('scope', 'mcp:use records:read');
        // The person's consent is unchanged; a new authorization may offer the rest again.
        $this->assertSame(self::ALL, ApiConsent::sole()->scopes);

        $this->allowed = null;
        $this->questions();
        $this->renew($narrowed)->assertOk()->assertJsonPath('scope', 'mcp:use records:read');
        $this->assertSame([['mcp:use', 'records:read']], $this->questions());
    }

    public function test_a_refusal_at_refresh_ends_the_lineage_and_is_audited(): void
    {
        foreach ([[], ['records:read']] as $allowed) {
            $this->allowed = null;
            $tokens = $this->connect();
            [$this->allowed, $this->reason] = [$allowed, 'suspended'];
            $this->renew($tokens)->assertBadRequest()->assertExactJson(['error' => 'invalid_grant']);
            $this->assertDatabaseCount('api_grants', 0);
            $audit = AuthAuditLog::where('event', AgentCredentials::ELIGIBILITY_EVENT)->sole();
            $this->assertSame(['suspended', ['client_id' => $this->client, 'api' => 'records']], [$audit->reason, $audit->metadata]);
            $this->assertSame((int) $this->owner->id, (int) $audit->user_id);
            $audit->delete();

            // Allowed again, the ended lineage stays ended.
            $this->allowed = null;
            $this->renew($tokens)->assertBadRequest();
        }
        $this->assertDatabaseMissing('auth_audit_log', ['event' => AgentCredentials::REUSE_EVENT]);
    }

    public function test_no_usable_answer_at_refresh_keeps_the_token_and_the_lineage(): void
    {
        $tokens = $this->connect();
        $before = ApiGrant::sole()->getAttributes();
        foreach ([403, 404, 409, 422, 429, 500] as $status) {
            $this->respond = static fn () => Http::response(['error' => 'synthetic'], $status);
            $this->unavailable($this->renew($tokens));
        }
        $this->respond = static fn () => throw new ConnectionException('synthetic timeout');
        $this->unavailable($this->renew($tokens));
        $this->assertSame($before, ApiGrant::sole()->getAttributes());
        $this->assertDatabaseMissing('auth_audit_log', ['event' => AgentCredentials::ELIGIBILITY_EVENT]);
        $this->respond = null;
        $this->renew($tokens)->assertOk();
    }

    public function test_a_replay_revokes_the_lineage_even_when_the_application_is_down(): void
    {
        $first = $this->connect();
        // After a narrowing, repeating the earlier scopes must not hide the replay either.
        $this->allowed = ['mcp:use'];
        $second = $this->renew($first)->assertOk()->json();
        $this->applicationDown();
        $this->questions();
        $this->renew($first, ['scope' => implode(' ', self::ALL)])->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
        $this->assertSame([], $this->questions(), 'The application is not asked about a replay.');
        $this->assertDatabaseCount('api_grants', 0);
        $this->assertDatabaseHas('auth_audit_log', ['event' => AgentCredentials::REUSE_EVENT]);
        $this->renew($second)->assertBadRequest();
    }

    public function test_a_refresh_the_provider_refuses_itself_never_asks(): void
    {
        $tokens = $this->connect();
        $this->renew($tokens, ['scope' => 'mcp:use'])->assertJsonPath('error', 'invalid_scope');
        $this->owner->forceFill(['disabled_at' => now()])->save();
        $this->renew($tokens)->assertBadRequest();
        $this->owner->forceFill(['disabled_at' => null])->save();
        RegisteredApplication::where('key', 'records')->update(['enabled' => false]);
        $this->renew($tokens)->assertBadRequest();
        RegisteredApplication::where('key', 'records')->update(['enabled' => true]);
        $this->assertSame([], $this->questions());
        $this->renew($tokens)->assertOk();
    }

    public function test_a_registration_someone_else_binds_while_the_application_answers_gets_no_consent(): void
    {
        $nonce = $this->screen()->assertOk()->viewData('nonce');
        $other = User::factory()->create(['user_role' => 'user']);
        $this->respond = function (array $answer) use ($other) {
            DB::table('api_agents')->where('id', $this->client)->update(['user_id' => $other->id]);

            return Http::response($answer);
        };
        $this->decide($nonce)->assertForbidden();
        $this->assertDatabaseCount('api_consents', 0);
        $this->assertDatabaseCount('api_grants', 0);
    }

    public function test_a_password_reset_while_the_application_answers_creates_no_personal_token(): void
    {
        $this->respond = function (array $answer) {
            User::whereKey($this->owner->id)->increment('credential_version');

            return Http::response($answer);
        };
        $this->personalToken()->assertStatus(422)->assertSee('Your sign-in has changed.');
        $this->assertDatabaseCount('api_personal_tokens', 0);
    }

    public function test_a_minimum_sign_in_raised_while_the_application_answers_creates_no_personal_token(): void
    {
        $this->respond = function (array $answer) {
            RegisteredApplication::where('key', 'records')->update(['minimum_sign_in' => 'phishing-resistant']);

            return Http::response($answer);
        };
        $this->personalToken()->assertStatus(422)->assertSee('needs a stronger sign-in');
        $this->assertDatabaseCount('api_personal_tokens', 0);
    }

    public function test_a_grant_that_changes_while_the_application_answers_is_checked_again(): void
    {
        // Other scopes than the ones asked about: the answer is not applied, and nothing is lost.
        $tokens = $this->connect();
        $this->respond = static function (array $answer) {
            ApiGrant::query()->update(['scopes' => ['mcp:use']]);

            return Http::response($answer);
        };
        $this->unavailable($this->renew($tokens));
        $this->respond = null;
        $tokens = $this->renew($tokens)->assertOk()->assertJsonPath('scope', 'mcp:use')->json();

        // Consent revoked meanwhile: the lineage ends as it would have.
        $this->respond = static function (array $answer) {
            ApiConsent::query()->update(['revoked_at' => now()]);

            return Http::response($answer);
        };
        $this->renew($tokens)->assertBadRequest();
        $this->assertDatabaseCount('api_grants', 0);

        // Rotated by another request meanwhile: a replay, though the application never answered.
        $this->respond = null;
        $tokens = $this->connect();
        $this->respond = static function () {
            ApiGrant::query()->update(['refresh_hash' => str_repeat('a', 64)]);

            return Http::response([], 500);
        };
        $this->renew($tokens)->assertBadRequest();
        $this->assertDatabaseHas('auth_audit_log', ['event' => AgentCredentials::REUSE_EVENT]);
        $this->assertDatabaseCount('api_grants', 0);
    }

    public function test_only_a_full_allowance_is_kept_for_a_minute_and_only_for_refreshes(): void
    {
        config(['auth-manager.api_eligibility.cache_store' => 'array']);
        $tokens = $this->connect();
        $tokens = $this->renew($tokens)->assertOk()->json();
        $tokens = $this->renew($tokens)->assertOk()->json();
        $this->assertSame([self::ALL], $this->questions());
        // Another scope set is another question, and authorize always asks.
        $other = $this->exchange($this->code(['scope' => 'mcp:use']))->json();
        $this->renew($other)->assertOk();
        $this->assertSame([['mcp:use'], ['mcp:use']], $this->questions());

        // Within the minute the allowance still stands; after it the application is asked again.
        $this->allowed = ['mcp:use', 'records:read'];
        $this->travel(59)->seconds();
        $tokens = $this->renew($tokens)->assertJsonPath('scope', implode(' ', self::ALL))->json();
        $this->travel(2)->seconds();
        $this->questions();
        $tokens = $this->renew($tokens)->assertJsonPath('scope', 'mcp:use records:read')->json();
        $this->allowed = [];
        $this->renew($tokens)->assertBadRequest();
        $this->assertSame([self::ALL, ['mcp:use', 'records:read']], $this->questions(), 'A narrowing is not kept.');
    }

    public function test_a_cache_that_cannot_be_used_only_costs_a_question(): void
    {
        Log::spy();
        config(['auth-manager.api_eligibility.cache_store' => 'missing']);
        $tokens = $this->connect();
        $this->renew($this->renew($tokens)->assertOk()->json())->assertOk();
        $this->assertCount(2, $this->questions());
        Log::shouldHaveReceived('warning')->once();
    }

    public function test_each_application_has_a_budget_of_questions(): void
    {
        Log::spy();
        $tokens = $this->connect();
        config(['auth-manager.api_eligibility.per_minute' => 3]);
        $tokens = $this->renew($tokens)->assertOk()->json();
        $this->questions();
        $this->unavailable($this->renew($tokens));
        $this->unavailable($this->renew($tokens));
        $this->assertSame([], $this->questions());
        // Logged once a minute, with the application's key and what went wrong, never the person.
        Log::shouldHaveReceived('warning')->once()->withArgs(fn (string $message, array $context): bool => $context === ['application' => 'records', 'outcome' => 'over_the_limit']);
        $this->travel(61)->seconds();
        $this->renew($tokens)->assertOk();
    }

    public function test_one_person_cannot_spend_an_applications_whole_budget(): void
    {
        $tokens = $this->connect();
        RateLimiter::clear($budget = 'api-eligibility:'.hash('sha256', self::ISSUER).':records');
        RateLimiter::increment($budget.':'.hash('sha256', $this->owner->providerSubject()), 60, 30);
        $this->unavailable($this->renew($tokens));
        $this->assertSame(0, RateLimiter::attempts($budget));
        $this->travel(61)->seconds();
        $this->renew($tokens)->assertOk();
    }

    public function test_introspection_never_asks_the_application(): void
    {
        $tokens = $this->connect();
        $personal = $this->personalToken()->assertCreated();
        preg_match('/data-token>(amp_[A-Za-z0-9]{48})</', $personal->getContent(), $match);
        $this->questions();
        $this->allowed = [];
        foreach ([$tokens['access_token'], $match[1]] as $token) {
            $this->introspect($token)->assertOk()->assertJsonPath('active', true);
        }
        $this->owner->forceFill(['disabled_at' => now()])->save();
        foreach ([$tokens['access_token'], $match[1]] as $token) {
            $this->introspect($token)->assertExactJson(['active' => false]);
        }
        $this->assertSame([], $this->questions());
    }

    private function personalToken(array $scopes = ['records:read']): TestResponse
    {
        return $this->browser()->post('/settings/api-tokens', ['name' => 'Export', 'api' => 'records', 'scopes' => $scopes, 'lifetime' => 'P30D']);
    }

    public function test_a_personal_token_needs_every_chosen_scope_allowed(): void
    {
        $this->browser()->get('/settings/api-tokens')->assertOk()->assertSee('Records API');
        $this->assertSame([], $this->questions(), 'Listing does not ask.');

        $this->allowed = ['records:read'];
        $this->personalToken(['records:read', 'records:write'])->assertStatus(422)->assertSee('Records does not allow your account: records:write.');
        $this->allowed = [];
        $this->reason = 'suspended';
        $this->personalToken()->assertStatus(422)->assertSee('Your account in Records is suspended.');
        $this->applicationDown();
        $this->personalToken()->assertStatus(422)->assertSee('Records could not confirm your access just now. Try again in a minute.');
        $this->assertDatabaseCount('api_personal_tokens', 0);

        $this->respond = null;
        $this->allowed = ['records:read'];
        $this->questions();
        $this->personalToken()->assertCreated();
        $this->assertSame([1], array_column($this->asked, 'transactions'));
        $this->assertSame([['records:read']], $this->questions());
        $this->assertSame(['records:read'], ApiPersonalToken::sole()->scopes);
    }

    public function test_an_application_that_cannot_be_asked_fails_the_release_check_and_issues_nothing(): void
    {
        $this->artisan('auth-manager:apis:check')->assertSuccessful();
        $tokens = $this->connect();
        $working = config('delegated-access');
        foreach ([
            'delegated access is off' => ['enabled' => false],
            'delegated access entry does not add eligibility' => ['applications' => ['records' => ['endpoint' => 'https://app.example.test/application-access', 'contract_version' => 3]]],
            'no delegated access signing key of its own' => ['keys_environment' => null, 'key_id' => 'shared-v1', 'private_key_path' => $this->assertionKey],
            'delegated access configuration is malformed' => ['applications' => ['records' => 'malformed']],
        ] as $message => $change) {
            config(['delegated-access' => [...$working, ...$change]]);
            $this->artisan('auth-manager:apis:check')->expectsOutputToContain($message)->assertFailed();
            $this->unavailable($this->screen());
            $this->unavailable($this->renew($tokens));
            $this->personalToken()->assertStatus(422);
        }
        $this->assertSame([], $this->questions());
        config(['delegated-access' => $working]);

        foreach (['database' => 'not one kept in the database', 'missing' => 'must name a configured store', 'array' => 'must not be the rate limiter store'] as $store => $message) {
            config(['auth-manager.api_eligibility.cache_store' => $store]);
            $this->artisan('auth-manager:apis:check')->expectsOutputToContain($message)->assertFailed();
        }
        config(['cache.limiter' => 'database']);
        $this->artisan('auth-manager:apis:check')->assertSuccessful();
    }
}
