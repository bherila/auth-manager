<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\AuthManager\Http\Controllers\LoginController;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\EmergencyAccessDesignation;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Support\FreshSignIn;
use BWH\AuthManager\Support\PublicAddresses;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Tests\TestCase;

/**
 * The email-first sign-in page and the upstream sign-in flow (docs/federation.md, "Signing in").
 * Issue #228, phase 1: A7, A8, A9, A19 to A21, A23 to A30, and gotchas G6, G7, G10, G13 to G16,
 * G18, G20 and G49. Synthetic data only; the upstream Auth Manager instance is faked over HTTP.
 */
class FederatedSignInTest extends TestCase
{
    use RefreshDatabase;

    private const ISSUER = 'https://kinship-id.example.test';

    private const DOMAIN = 'family.example.test';

    private const SUBJECT = 'UpstreamSubject7';

    private const SECRET = 'synthetic-upstream-secret-marker';

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        config([
            'auth-manager.federation.enabled' => true,
            'auth-manager.federation.allowed_issuers' => [],
            'auth-manager.federation.client_secrets' => ['kinship-upstream' => self::SECRET],
            'auth-manager.sign_in.code_after_password' => false,
            'auth-manager.sign_in.trusted_devices' => false,
        ]);
        $this->fakeUpstream();
    }

    public function test_a9_a19_without_federation_or_an_enabled_rule_the_sign_in_page_is_unchanged(): void
    {
        $provider = $this->provider();
        $rule = $this->rule($provider, enabled: false);
        $this->get('/login')->assertOk()->assertSee('id="password-login-form"', false)->assertDontSee('id="email-route-form"', false);

        $rule->forceFill(['enabled' => true])->save();
        config(['auth-manager.federation.enabled' => false]);
        $this->get('/login')->assertOk()->assertSee('id="password-login-form"', false)->assertDontSee('id="email-route-form"', false);
        foreach (['/login/continue', '/login/change-email', '/login/federation/start'] as $url) {
            $this->post($url, ['email' => 'person@'.self::DOMAIN])->assertNotFound();
        }
        $this->get('/login/federation/kinship/callback?code=c&state=s')->assertNotFound();
    }

    public function test_a20_g17_the_first_step_names_no_provider_issuer_domain_or_rule(): void
    {
        $this->rule($this->provider());

        // One form: a local person signs in in one step; the page routes as they type.
        $this->get('/login')->assertOk()
            ->assertSee('id="password-login-form"', false)
            ->assertSee('data-route-url="'.route('auth-manager.login.route').'"', false)
            ->assertSee('id="route-notice"', false)
            ->assertSee('id="passkey-login-mount"', false)
            ->assertSee('autocomplete="username webauthn"', false)
            ->assertSee('autocomplete="current-password"', false)
            ->assertDontSee('id="change-email"', false)
            ->assertDontSee('Kinship')
            ->assertDontSee('kinship')
            ->assertDontSee(self::DOMAIN)
            ->assertDontSee('sign_in_rule');
    }

    public function test_route_lookup_names_the_domain_provider_and_changes_nothing(): void
    {
        $this->rule($this->provider());

        $this->postJson('/login/route', ['email' => 'routing@'.self::DOMAIN])->assertOk()
            ->assertExactJson(['provider' => 'Kinship Directory', 'matched' => self::DOMAIN, 'available' => true, 'required' => false, 'email_code' => true])
            ->assertHeader('Cache-Control', 'no-store, private');
        $this->postJson('/login/route', ['email' => 'routing@elsewhere.example.test'])->assertOk()
            ->assertExactJson(['provider' => null, 'matched' => null, 'available' => false, 'required' => false, 'email_code' => true]);
        $this->assertNull(session(FederatedSignIn::ROUTE_KEY), 'a lookup routes nothing: the server decides on submit');
        $this->postJson('/login/route', ['email' => 'not an address'])->assertUnprocessable();

        config(['auth-manager.federation.enabled' => false]);
        $this->postJson('/login/route', ['email' => 'routing@'.self::DOMAIN])->assertNotFound();
    }

    public function test_route_lookup_answers_required_rules_and_is_throttled_per_domain(): void
    {
        $this->rule($this->provider())->forceFill(['mode' => SignInRule::MODE_REQUIRED])->save();

        $this->postJson('/login/route', ['email' => 'routing@'.self::DOMAIN])->assertOk()->assertJsonPath('required', true);
        for ($i = 0; $i < 9; $i++) {
            $this->postJson('/login/route', ['email' => 'routing@'.self::DOMAIN])->assertOk();
        }
        $this->postJson('/login/route', ['email' => 'routing@'.self::DOMAIN])->assertStatus(429);
    }

    public function test_a_required_address_rule_routes_that_address_alone(): void
    {
        $rule = $this->rule($this->provider());
        $rule->forceFill(['mode' => SignInRule::MODE_REQUIRED])->save();
        DB::table('sign_in_rule_domains')->update(['domain' => 'person@mail.example.test']);
        foreach (['person', 'other'] as $name) {
            User::factory()->create(['email' => $name.'@mail.example.test', 'password' => 'correct-password']);
        }

        $this->postJson('/login/route', ['email' => 'Person@mail.example.test'])->assertOk()
            ->assertExactJson(['provider' => 'Kinship Directory', 'matched' => 'person@mail.example.test', 'available' => true, 'required' => true, 'email_code' => false]);
        $this->postJson('/login/route', ['email' => 'other@mail.example.test'])->assertOk()
            ->assertExactJson(['provider' => null, 'matched' => null, 'available' => false, 'required' => false, 'email_code' => true]);

        // The password is never checked for the one address, and still works for its neighbour.
        $this->post('/login', ['email' => 'person@mail.example.test', 'password' => 'correct-password']);
        $this->assertGuest();
        $this->post('/login', ['email' => 'other@mail.example.test', 'password' => 'correct-password'])->assertSessionHasNoErrors();
        $this->assertAuthenticated();
    }

    public function test_continue_with_starts_upstream_at_once(): void
    {
        $this->rule($this->provider());

        // Without `start` a `confirm` rule shows the routed step; the routed form's button sends `start`.
        $this->post('/login/continue', ['email' => 'person@'.self::DOMAIN])->assertRedirect('/login');
        $started = $this->post('/login/continue', ['email' => 'person@'.self::DOMAIN, 'start' => '1'])->assertRedirect();
        $this->assertStringStartsWith(self::ISSUER.'/oauth/authorize?', (string) $started->headers->get('Location'));
    }

    public function test_g18_known_and_unknown_addresses_in_a_routed_domain_get_the_same_answer(): void
    {
        $this->rule($this->provider());
        User::factory()->create(['email' => 'known@'.self::DOMAIN]);

        $known = $this->post('/login/continue', ['email' => 'known@'.self::DOMAIN]);
        $knownPage = $this->get('/login')->getContent();
        $this->post('/login/change-email');
        $unknown = $this->post('/login/continue', ['email' => 'unknown@'.self::DOMAIN]);
        $unknownPage = $this->get('/login')->getContent();

        $this->assertSame($known->getStatusCode(), $unknown->getStatusCode());
        $this->assertSame($known->headers->get('Location'), $unknown->headers->get('Location'));
        $this->assertSame(
            $this->withoutTokens(str_replace('known@', 'unknown@', $knownPage)),
            $this->withoutTokens($unknownPage),
        );
    }

    public function test_a21_an_address_that_matches_no_rule_continues_to_the_local_methods(): void
    {
        $this->rule($this->provider());
        $person = User::factory()->create(['email' => 'person@elsewhere.example.test']);

        $this->post('/login/continue', ['email' => 'person@elsewhere.example.test'])->assertRedirect('/login');
        $this->get('/login')->assertOk()
            ->assertSee('id="password-login-form"', false)
            ->assertSee('value="person@elsewhere.example.test"', false)
            ->assertSee('id="change-email"', false)
            ->assertDontSee('Kinship');

        $this->post('/login', ['email' => $person->email, 'password' => 'password'])->assertRedirect();
        $this->assertAuthenticatedAs($person);
    }

    public function test_a24_a_linked_account_signs_in_as_the_same_local_subject(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $subject = $person->providerSubject();
        $link = $this->link($person, $provider);

        [$state, $query] = $this->startFlow('person@'.self::DOMAIN);
        $this->assertSame('synthetic-client', $query['client_id']);
        $this->assertSame(FederatedSignIn::callbackUrl($provider), $query['redirect_uri']);
        $this->assertSame('identity:read', $query['scope']);
        // G20: nothing about the typed address goes upstream.
        $this->assertArrayNotHasKey('login_hint', $query);

        $this->upstreamCallback($state)->assertRedirect();
        $this->assertAuthenticatedAs($person);
        $this->assertSame($subject, $person->fresh()->providerSubject());
        $this->assertNotNull($link->fresh()->last_authenticated_at);
        $this->assertNotNull($link->fresh()->window_renewed_at);
        $this->assertSame('federated', AuthAuditLog::query()->where('event', AuthAuditLog::EVENT_LOGIN_SUCCEEDED)->sole()->auth_method);
    }

    public function test_signing_in_upstream_twice_reaches_the_same_account_and_creates_none(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $this->link($person, $provider);
        $accounts = User::withTrashed()->count();

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->upstreamCallback($state)->assertRedirect();
        $this->assertAuthenticatedAs($person);

        Auth::logout();
        $this->flushSession();
        // The second time typed in another case, with the upstream reporting another case too.
        $this->fakeUpstream(['email' => 'PERSON@'.strtoupper(self::DOMAIN)]);
        [$state] = $this->startFlow('Person@'.strtoupper(self::DOMAIN));
        $this->upstreamCallback($state)->assertRedirect();

        $this->assertAuthenticatedAs($person);
        $this->assertSame($accounts, User::withTrashed()->count());
        $this->assertSame(1, LinkedIdentity::query()->count());
    }

    public function test_a29_a_federated_sign_in_is_single_at_the_callback_time_whatever_the_upstream_reports(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $this->link($person, $provider);
        $this->fakeUpstream(['acr' => 'phishing-resistant', 'amr' => ['hwk', 'otp'], 'auth_time' => now()->subDay()->timestamp]);

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->travel(30)->seconds();
        $this->upstreamCallback($state)->assertRedirect();

        $context = AuthenticationContext::for(request()->setUserResolver(fn () => $person), $person);
        $this->assertNotNull($context);
        $this->assertSame(AuthenticationRequirement::ACR_SINGLE, $context['acr']);
        $this->assertSame(['fed'], $context['amr']);
        $this->assertSame(now()->timestamp, $context['auth_time']);
    }

    public function test_a25_preferred_mode_keeps_the_local_methods_offered_and_working(): void
    {
        $this->rule($this->provider());
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);

        $this->post('/login/continue', ['email' => $person->email])->assertRedirect('/login');
        $this->get('/login')->assertOk()
            ->assertSee('id="federation-start-form"', false)
            ->assertSee('Continue with Kinship Directory')
            ->assertSee('id="password-login-form"', false)
            ->assertSee('id="passkey-login-mount"', false);

        $this->post('/login', ['email' => $person->email, 'password' => 'password'])->assertRedirect();
        $this->assertAuthenticatedAs($person);
    }

    public function test_the_redirect_prompt_goes_upstream_straight_after_the_address(): void
    {
        $this->rule($this->provider(), prompt: 'redirect');

        $response = $this->post('/login/continue', ['email' => 'person@'.self::DOMAIN]);
        $this->assertStringStartsWith(self::ISSUER.'/oauth/authorize?', (string) $response->headers->get('Location'));
    }

    public function test_a26_g6_an_unlinked_upstream_identity_is_never_linked_automatically_and_its_owner_links_it(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        // Same address upstream as an account here: still nothing links or signs in by address.
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->upstreamCallback($state)->assertRedirect('/login');
        $this->assertGuest();
        $this->assertSame(0, LinkedIdentity::query()->count());
        $this->get('/login')->assertOk()
            ->assertSee("isn't linked to an account here yet")
            ->assertSee('id="password-login-form"', false);

        $this->post('/login', ['email' => $person->email, 'password' => 'password'])
            ->assertRedirect(route('auth-manager.settings.linked-identities.confirm'));
        $this->assertSame(0, LinkedIdentity::query()->count());
        $this->get('/settings/linked-identities/confirm')->assertOk()->assertSee('Link Kinship Directory');

        $this->post('/settings/linked-identities')->assertRedirect(route('auth-manager.settings.account'));
        $link = LinkedIdentity::query()->sole();
        $this->assertSame($person->id, $link->user_id);
        $this->assertSame(self::SUBJECT, $link->upstream_subject);
        $this->assertSame('self', $link->linked_by);
        $this->assertSame('upstream_sign_in', $link->verification_source);
        $this->assertSame('person@'.self::DOMAIN, $link->verified_email);
        $this->assertNotNull($link->last_authenticated_at);
        $this->assertDatabaseHas('auth_audit_log', ['event' => 'linked_identity_bound']);

        // The pending link is spent: it can't be linked again or to anyone else.
        $this->post('/settings/linked-identities')->assertRedirect(route('auth-manager.settings.account'));
        $this->assertSame(1, LinkedIdentity::query()->count());
    }

    public function test_a7_linking_needs_a_fresh_local_sign_in_and_a_federated_session_is_not_one(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $pending = [
            FederatedSignIn::PENDING_LINK_KEY => [
                'provider_id' => $provider->id, 'issuer' => self::ISSUER, 'subject' => self::SUBJECT,
                'email' => 'person@'.self::DOMAIN, 'email_verified' => true, 'intended' => null, 'at' => now()->timestamp,
            ],
        ];

        // A session without a recent credential presentation.
        $this->signedIn($person, $pending)->post('/settings/linked-identities')
            ->assertRedirect(route('auth-manager.settings.linked-identities.confirm'));
        $this->assertSame(0, LinkedIdentity::query()->count());

        // A federated sign-in, just now, is no proof for this account's own credentials either.
        $this->signedIn($person, [...$pending, AuthenticationContext::SESSION_KEY => [
            'user_id' => (string) $person->id, 'auth_time' => now()->timestamp, 'amr' => ['fed'], 'acr' => AuthenticationRequirement::ACR_SINGLE, 'presentation' => 'p',
        ]])->post('/settings/linked-identities')->assertRedirect(route('auth-manager.settings.linked-identities.confirm'));
        $this->assertSame(0, LinkedIdentity::query()->count());

        // Without a completed upstream sign-in in this browser there is nothing to link.
        $this->flushSession();
        $this->signedIn($person, $this->fresh($person))->post('/settings/linked-identities')
            ->assertRedirect(route('auth-manager.settings.account'));
        $this->assertSame(0, LinkedIdentity::query()->count());
    }

    /** Without a recent local sign-in the link page offers Sign in again, which keeps the pending link and comes back to it. */
    public function test_a_stale_session_signs_in_again_to_confirm_a_link(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $pending = [FederatedSignIn::PENDING_LINK_KEY => [
            'provider_id' => $provider->id, 'issuer' => self::ISSUER, 'subject' => self::SUBJECT,
            'email' => 'person@'.self::DOMAIN, 'email_verified' => true, 'intended' => null, 'at' => now()->timestamp,
        ]];

        $page = $this->signedIn($person, $pending)->get('/settings/linked-identities/confirm')->assertOk()
            ->assertSee('data-test="link-sign-in-again"', false)->assertDontSee('Sign out, choose');
        preg_match('~href="([^"]*/sign-in-again\?[^"]*)"~', $page->getContent(), $link);
        $href = html_entity_decode($link[1] ?? '');
        parse_str((string) parse_url($href, PHP_URL_QUERY), $query);
        $this->assertSame(['purpose' => 'credentials', 'return' => '/settings/linked-identities/confirm'], $query);

        $this->get($href)->assertRedirect(route('auth-manager.login'));
        $this->assertSame('/sign-in-again/return', session('url.intended'));
        $this->assertNotNull(session(FederatedSignIn::PENDING_LINK_KEY));

        $this->withSession($this->fresh($person))->get('/settings/linked-identities/confirm')->assertOk()
            ->assertDontSee('data-test="link-sign-in-again"', false)->assertSee('Link Kinship Directory');
    }

    public function test_declining_the_link_returns_the_sign_in_to_where_it_was_going(): void
    {
        $this->rule($this->provider());
        $person = User::factory()->create(['email' => 'person@elsewhere.example.test']);
        $consent = 'http://localhost/oauth/authorize?client_id=synthetic&state=outer';

        session(['url.intended' => $consent]);
        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->upstreamCallback($state)->assertRedirect('/login');
        $this->post('/login/federation/link/cancel')->assertRedirect('/login');
        $this->get('/login')->assertDontSee("isn't linked to an account here yet");

        $this->post('/login', ['email' => $person->email, 'password' => 'password'])->assertRedirect($consent);
        $this->assertSame(0, LinkedIdentity::query()->count());
    }

    public function test_declining_the_link_after_signing_in_resumes_the_application(): void
    {
        $this->rule($this->provider());
        $person = User::factory()->create(['email' => 'person@elsewhere.example.test']);
        $consent = 'http://localhost/oauth/authorize?client_id=synthetic&state=outer';

        session(['url.intended' => $consent]);
        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->upstreamCallback($state)->assertRedirect('/login');
        $this->post('/login', ['email' => $person->email, 'password' => 'password'])
            ->assertRedirect(route('auth-manager.settings.linked-identities.confirm'));

        $this->post('/login/federation/link/cancel')->assertRedirect($consent);
        $this->assertAuthenticatedAs($person);
        $this->assertSame(0, LinkedIdentity::query()->count());
    }

    public function test_an_unlinked_upstream_sign_in_can_be_linked_for_ten_minutes_only(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->upstreamCallback($state)->assertRedirect('/login');
        $this->travel(FederatedSignIn::PENDING_LINK_TTL + 1)->seconds();
        $this->signedIn($person, $this->fresh($person))->post('/settings/linked-identities')
            ->assertRedirect(route('auth-manager.settings.account'))->assertSessionHasErrors('link');
        $this->assertSame(0, LinkedIdentity::query()->count());
    }

    public function test_an_emergency_access_administrator_cannot_link_itself(): void
    {
        $provider = $this->provider();
        $admin = User::factory()->create(['user_role' => 'admin']);
        EmergencyAccessDesignation::query()->forceCreate(['user_id' => $admin->id, 'designated_by' => $admin->id, 'designated_at' => now()]);

        $this->signedIn($admin, [...$this->fresh($admin), FederatedSignIn::PENDING_LINK_KEY => [
            'provider_id' => $provider->id, 'issuer' => self::ISSUER, 'subject' => self::SUBJECT,
            'email' => 'admin@'.self::DOMAIN, 'email_verified' => true, 'intended' => null, 'at' => now()->timestamp,
        ]])->post('/settings/linked-identities')->assertRedirect(route('auth-manager.settings.account'))->assertSessionHasErrors('link');
        $this->assertSame(0, LinkedIdentity::query()->count());
    }

    public function test_a6_a_retired_pair_neither_signs_in_nor_links_without_an_administrator(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $former = User::factory()->create();
        $link = $this->link($former, $provider);
        $link->forceFill(['user_id' => null, 'former_user_id' => $former->id, 'retired_at' => now(), 'retired_reason' => 'unlinked'])->save();

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->upstreamCallback($state)->assertRedirect('/login')->assertSessionHasErrors('federation');
        $this->assertGuest();
        $this->assertNull(session(FederatedSignIn::PENDING_LINK_KEY));
    }

    public function test_a_link_retired_while_the_callback_runs_signs_nobody_in(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $link = $this->link($person, $provider);

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        // An administrator unlinks it just after the callback found it and before it signs in.
        $retired = false;
        LinkedIdentity::retrieved(static function (LinkedIdentity $found) use (&$retired, $link): void {
            if (! $retired && $found->is($link)) {
                $retired = true;
                DB::table('linked_identities')->where('id', $link->id)
                    ->update(['user_id' => null, 'former_user_id' => $link->user_id, 'retired_at' => now(), 'retired_reason' => 'unlinked']);
                DB::table('users')->where('id', $link->user_id)->increment('credential_version');
            }
        });

        $this->upstreamCallback($state)->assertRedirect('/login')->assertSessionHasErrors('federation');
        $this->assertTrue($retired);
        $this->assertGuest();
        $this->assertNull($link->fresh()->last_authenticated_at);
    }

    public function test_an_unlink_after_the_sign_in_ends_the_new_session_at_its_next_request(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $this->link($person, $provider);

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->upstreamCallback($state)->assertRedirect();
        $this->assertSame((int) $person->fresh()->credential_version, session(EnsureCredentialVersion::SESSION_KEY));

        // The unlink commits after the sign-in: it advances the generation the session carries.
        DB::table('users')->where('id', $person->id)->increment('credential_version');
        // A new request reads the account again, as a real one does.
        Auth::forgetGuards();
        $this->get('/settings')->assertRedirect();
        $this->assertGuest();
    }

    public function test_a_disabled_account_with_a_link_is_refused(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN, 'user_role' => 'disabled']);
        $this->link($person, $provider);

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->upstreamCallback($state)->assertRedirect('/login')->assertSessionHasErrors('federation');
        $this->assertGuest();
    }

    public function test_a23_change_email_leaves_no_pending_flow_usable(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $this->link(User::factory()->create(), $provider);

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->post('/login/change-email')->assertRedirect('/login');
        $this->get('/login')->assertSee('data-route-url=', false)->assertDontSee('id="change-email"', false);

        $this->upstreamCallback($state)->assertRedirect('/login')->assertSessionHasErrors('federation');
        $this->assertGuest();
        $this->assertTokenNeverRequested();
    }

    public function test_a8_g15_a_callback_without_this_browsers_pending_flow_is_refused_before_the_code_is_used(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $this->link(User::factory()->create(), $provider);

        $this->upstreamCallback('forged-state')->assertRedirect('/login')->assertSessionHasErrors('federation');

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        // Another browser: a session without this one's flow or binding.
        $this->flushSession();
        $this->upstreamCallback($state)->assertRedirect('/login')->assertSessionHasErrors('federation');
        $this->assertGuest();
        $this->assertTokenNeverRequested();
    }

    public function test_g7_a_callback_reaching_a_signed_in_browser_signs_nobody_in(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $other = User::factory()->create();
        $this->link(User::factory()->create(), $provider);

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->actingAs($other);
        $this->upstreamCallback($state)->assertRedirect(route('auth-manager.home'));
        $this->assertAuthenticatedAs($other);
        $this->assertTokenNeverRequested();
    }

    public function test_g10_a_missing_or_wrong_issuer_is_refused_before_the_code_is_used(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $this->link(User::factory()->create(), $provider);

        foreach ([null, 'https://other-id.example.test'] as $issuer) {
            [$state] = $this->startFlow('person@'.self::DOMAIN);
            $this->upstreamCallback($state, $issuer)->assertRedirect('/login')->assertSessionHasErrors('federation');
            $this->assertGuest();
            $this->post('/login/change-email');
        }
        $this->assertTokenNeverRequested();
    }

    public function test_a_cancelled_upstream_sign_in_returns_to_the_routed_step(): void
    {
        $this->rule($this->provider());

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->get('/login/federation/kinship/callback?'.http_build_query(['error' => 'access_denied', 'state' => $state, 'iss' => self::ISSUER]))
            ->assertRedirect('/login');
        $this->get('/login')->assertSee('Sign-in with Kinship Directory was cancelled.')->assertSee('id="federation-start-form"', false);
        $this->assertGuest();
    }

    public function test_a27_g13_each_flow_returns_to_the_request_it_started_from(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $this->link($person, $provider);
        $first = 'http://localhost/oauth/authorize?client_id=first&redirect_uri=https%3A%2F%2Ffirst.example.test%2Fcb&scope=identity%3Aread&state=outer-one';
        $second = 'http://localhost/oauth/authorize?client_id=second&redirect_uri=https%3A%2F%2Fsecond.example.test%2Fcb&scope=identity%3Aread&state=outer-two';

        session(['url.intended' => $first]);
        [$firstState, $firstQuery] = $this->startFlow('person@'.self::DOMAIN);
        // A second tab starts its own authorization request and flow.
        session(['url.intended' => $second]);
        $response = $this->post('/login/federation/start');
        $this->assertStringStartsWith(self::ISSUER.'/oauth/authorize?', (string) $response->headers->get('Location'));

        // G11: the outer request's state never reaches the upstream.
        $this->assertNotSame('outer-one', $firstQuery['state']);
        $this->upstreamCallback($firstState)->assertRedirect($first);
        $this->assertAuthenticatedAs($person);
    }

    public function test_a27_a_second_tab_finishing_after_the_first_signed_in_returns_to_its_own_request(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $this->link($person, $provider);
        $first = 'http://localhost/oauth/authorize?client_id=first&state=outer-one';
        $second = 'http://localhost/oauth/authorize?client_id=second&state=outer-two';

        session(['url.intended' => $first]);
        [$firstState] = $this->startFlow('person@'.self::DOMAIN);
        session(['url.intended' => $second]);
        $location = (string) $this->post('/login/federation/start')->headers->get('Location');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $secondQuery);

        $this->upstreamCallback($firstState)->assertRedirect($first);
        $this->assertAuthenticatedAs($person);
        // The second callback signs nobody in and spends no code, but its tab resumes its request.
        $this->upstreamCallback($secondQuery['state'])->assertRedirect($second);
        $this->assertAuthenticatedAs($person);
        Http::assertSentCount(2);
    }

    public function test_a_password_challenge_left_open_in_another_tab_ends_with_a_federated_sign_in(): void
    {
        Mail::fake();
        Notification::fake();
        config(['auth-manager.sign_in.code_after_password' => true]);
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $this->link($person, $provider);

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        // Another tab: a password accepted, its emailed code not yet entered.
        $this->post('/login', ['email' => $person->email, 'password' => 'password'])->assertRedirect('/login');
        $token = session(LoginController::PASSWORD_CHALLENGE_SESSION_KEY.'.token');
        $this->assertIsString($token);

        $this->upstreamCallback($state)->assertRedirect();
        $this->assertAuthenticatedAs($person);
        $this->assertNull(session(LoginController::PASSWORD_CHALLENGE_SESSION_KEY));
        $this->assertNull(session((string) config('bherila-auth.two_factor.session_user_key')));
        $this->assertTrue((bool) TwoFactorAttempt::query()->where('token', TwoFactorAttempt::tokenIndex($token))->value('is_used'));
    }

    public function test_g14_a_return_address_in_the_request_is_ignored(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $this->link(User::factory()->create(['email' => 'person@'.self::DOMAIN]), $provider);

        $this->post('/login/continue', ['email' => 'person@'.self::DOMAIN, 'redirect' => 'https://attacker.example.test/']);
        $start = $this->post('/login/federation/start?return=https%3A%2F%2Fattacker.example.test%2F', ['intended' => 'https://attacker.example.test/']);
        parse_str((string) parse_url((string) $start->headers->get('Location'), PHP_URL_QUERY), $query);
        $done = $this->upstreamCallback($query['state']);
        $this->assertStringStartsNotWith('https://attacker.example.test', (string) $done->headers->get('Location'));
    }

    public function test_g16_a28_g38_no_upstream_artifact_or_secret_reaches_the_browser_or_the_session(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $this->link($person, $provider);

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $done = $this->upstreamCallback($state);
        $location = (string) $done->headers->get('Location');
        foreach (['upstream-code', $state, 'upstream-access-marker', 'upstream-refresh-marker', self::ISSUER, self::SUBJECT, self::SECRET] as $artifact) {
            $this->assertStringNotContainsString($artifact, $location);
        }
        // The session keeps no upstream token, subject or secret (`_previous` is the browser's own
        // request URL, which held the spent code).
        $session = json_encode(array_diff_key(session()->all(), ['_previous' => true]), JSON_UNESCAPED_SLASHES) ?: '';
        foreach (['upstream-code', 'upstream-access-marker', 'upstream-refresh-marker', self::ISSUER, self::SUBJECT, self::SECRET] as $artifact) {
            $this->assertStringNotContainsString($artifact, $session);
        }
        foreach (AuthAuditLog::query()->get() as $row) {
            $this->assertStringNotContainsString(self::SECRET, json_encode($row->toArray(), JSON_UNESCAPED_SLASHES) ?: '');
            $this->assertStringNotContainsString('upstream-access-marker', json_encode($row->toArray(), JSON_UNESCAPED_SLASHES) ?: '');
        }
    }

    public function test_g49_the_upstreams_email_verified_never_proves_the_local_address(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->unverified()->create(['email' => 'person@'.self::DOMAIN]);
        $this->link($person, $provider);

        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->upstreamCallback($state)->assertRedirect();
        $this->assertAuthenticatedAs($person);
        $this->assertNull($person->fresh()->email_verified_at);
    }

    public function test_a10_a17_a_provider_outside_the_deployment_limits_cannot_start(): void
    {
        $provider = $this->provider();
        $this->rule($provider, prompt: 'redirect');
        config(['auth-manager.federation.allowed_issuers' => ['https://other-id.example.test']]);

        $this->post('/login/continue', ['email' => 'person@'.self::DOMAIN])->assertRedirect('/login');
        $this->get('/login')->assertSee("Kinship Directory isn't available right now.")->assertDontSee('id="federation-start-form"', false);
        $this->post('/login/federation/start')->assertRedirect('/login')->assertSessionHasErrors('email');

        // A provider naming this instance's own issuer is refused as a second hop.
        config(['auth-manager.federation.allowed_issuers' => []]);
        $provider->forceFill(['issuer' => rtrim((string) config('app.url'), '/')])->save();
        $this->post('/login/federation/start')->assertRedirect('/login')->assertSessionHasErrors('email');
    }

    public function test_a17_a_mounted_federation_callback_cannot_start_another_upstream_hop(): void
    {
        $this->rule($this->provider());
        $this->post('/login/continue', ['email' => 'person@'.self::DOMAIN])->assertRedirect('/login');
        foreach ([
            ['auth_manager_federation' => '1'],
            ['redirect_uri' => 'https://another.example.test/auth/login/federation/other/callback'],
        ] as $outer) {
            session(['url.intended' => url('/oauth/authorize').'?'.http_build_query($outer)]);
            $this->post('/login/federation/start')->assertForbidden();
        }
        $this->assertTokenNeverRequested();
    }

    public function test_a17_an_existing_federated_session_upstream_does_not_allow_a_second_hop(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $this->link(User::factory()->create(), $provider);
        $this->fakeUpstream(['amr' => ['fed']]);
        [$state, $query] = $this->startFlow('person@'.self::DOMAIN);
        $this->assertSame('1', $query['auth_manager_federation']);
        $this->upstreamCallback($state)->assertRedirect('/login')->assertSessionHasErrors('federation');
        $this->assertGuest();
    }

    public function test_b8_both_local_logout_paths_require_a_new_upstream_presentation_even_on_retry(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $person = User::factory()->create();
        $this->link($person, $provider);
        foreach (['/logout', '/oauth/end-session'] as $path) {
            $this->signedIn($person, []);
            $this->call($path === '/logout' ? 'POST' : 'GET', $path)->assertRedirect();
            $this->assertGuest();
            [$state, $query] = $this->startFlow('person@'.self::DOMAIN);
            $this->assertSame('login', $query['prompt']);
            // A silent response without auth_time cannot satisfy the request.
            $this->upstreamCallback($state)->assertRedirect('/login')->assertSessionHasErrors('federation');
            $this->assertGuest();
            [, $retry] = $this->startFlow('person@'.self::DOMAIN);
            $this->assertSame('login', $retry['prompt']);
        }
    }

    /**
     * An account that must sign in through its organization can sign in again, upstream, for an
     * access list; for passkeys it cannot, and the status says so, so pages explain rather than link.
     */
    /** Through the real flow: the only proof is the upstream sign-in itself. */
    public function test_a_required_account_adds_a_first_passkey_after_signing_in_again_upstream(): void
    {
        $provider = $this->provider();
        $this->rule($provider)->forceFill(['mode' => SignInRule::MODE_REQUIRED, 'fallback_mode' => SignInRule::FALLBACK_PROVIDER_DISABLED, 'fallback_methods' => ['passkey']])->save();
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $this->link($person, $provider);
        [$state] = $this->startFlow($person->email);
        $this->upstreamCallback($state)->assertRedirect();
        $this->postJson('/api/passkeys/register/options')->assertOk()->assertJsonStructure(['challenge']);

        $this->travel(FreshSignIn::seconds() + 1)->seconds();
        $this->postJson('/api/passkeys/register/options')->assertForbidden()->assertJsonPath('error', FreshSignIn::REQUIRED);
        $again = $this->get('/sign-in-again?'.http_build_query(['purpose' => 'credentials', 'return' => '/settings']))->assertRedirect();
        parse_str((string) parse_url((string) $again->headers->get('Location'), PHP_URL_QUERY), $query);
        $this->assertSame('login', $query['prompt']);
        $this->fakeUpstream(['auth_time' => now()->timestamp]);
        $this->upstreamCallback($query['state'])->assertRedirect('/sign-in-again/return');
        $this->get('/sign-in-again/return')->assertRedirect('/settings')->assertSessionHasNoErrors();
        $this->postJson('/api/passkeys/register/options')->assertOk();
        // Linking another identity still needs a sign-in on this site.
        $this->assertFalse(RequireRecentPasskeyAuthentication::hasRecentLocalAuthentication(request()));
    }

    public function test_a_provider_that_resolves_to_a_private_address_is_never_contacted_unless_the_deployment_lists_it(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $this->link(User::factory()->create(['email' => 'person@'.self::DOMAIN]), $provider);
        $this->app->instance(PublicAddresses::class, new class extends PublicAddresses
        {
            public function resolve(string $host): array
            {
                return [];
            }
        });
        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->upstreamCallback($state)->assertStatus(503);
        $this->assertGuest();
        Http::assertNothingSent();

        config(['auth-manager.federation.allowed_issuers' => [self::ISSUER]]);
        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->upstreamCallback($state)->assertRedirect();
        $this->assertAuthenticated();
    }

    public function test_a_required_account_signs_in_again_upstream_for_access_lists_only(): void
    {
        $provider = $this->provider();
        $this->rule($provider)->forceFill(['mode' => SignInRule::MODE_REQUIRED])->save();
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $this->link($person, $provider);
        [$state] = $this->startFlow($person->email);
        $this->upstreamCallback($state)->assertRedirect();
        $this->assertAuthenticatedAs($person);

        $this->getJson('/api/session/fresh-sign-in')->assertOk()
            ->assertJsonPath('available.app_access', true)
            ->assertJsonPath('available.credentials', false)
            ->assertJsonPath('upstream', 'Kinship Directory');

        $upstream = $this->get('/sign-in-again?'.http_build_query(['purpose' => 'app_access', 'return' => '/applications/manage']))->assertRedirect();
        $this->assertStringStartsWith(self::ISSUER.'/oauth/authorize?', (string) $upstream->headers->get('Location'));
        parse_str((string) parse_url((string) $upstream->headers->get('Location'), PHP_URL_QUERY), $query);
        $this->assertSame('login', $query['prompt']);

        $this->get('/sign-in-again?'.http_build_query(['purpose' => 'credentials', 'return' => '/settings/passkeys']))
            ->assertRedirect('/settings/passkeys')->assertSessionHasErrors('sign_in_again');
    }

    public function test_b7_required_reauthentication_proves_the_same_local_subject_and_resumes_the_original_request(): void
    {
        $provider = $this->provider();
        $this->rule($provider)->forceFill(['mode' => SignInRule::MODE_REQUIRED])->save();
        $person = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $this->link($person, $provider);
        [$state] = $this->startFlow($person->email);
        $this->upstreamCallback($state)->assertRedirect();
        $this->assertAuthenticatedAs($person);
        $before = session(AuthenticationContext::SESSION_KEY);
        $outer = url('/oauth/authorize').'?client_id=original&prompt=login&state=outer';
        $start = $this->get($outer)->assertRedirect();
        parse_str((string) parse_url((string) $start->headers->get('Location'), PHP_URL_QUERY), $query);
        $this->assertSame('login', $query['prompt']);
        $this->assertNotSame('outer', $query['state']);

        // A second tab may have selected another application when the first is cancelled.
        $this->get($outer.'&tab=two')->assertRedirect();
        $this->get('/login/federation/kinship/callback?'.http_build_query([
            'error' => 'access_denied', 'state' => $query['state'], 'iss' => self::ISSUER,
        ]))->assertRedirect('/login')->assertSessionHas('url.intended', $outer);
        $this->get('/login')->assertOk()->assertSee('id="federation-start-form"', false)->assertDontSee('id="password-login-form"', false);
        $retry = $this->post('/login/federation/start')->assertRedirect();
        parse_str((string) parse_url((string) $retry->headers->get('Location'), PHP_URL_QUERY), $retryQuery);
        $this->assertSame('login', $retryQuery['prompt']);
        $this->assertNotSame($query['state'], $retryQuery['state']);
        $this->fakeUpstream(['auth_time' => now()->timestamp]);
        $this->upstreamCallback($retryQuery['state'])->assertRedirect($outer);
        $this->assertAuthenticatedAs($person);
        $this->assertNotSame($before['presentation'], session(AuthenticationContext::SESSION_KEY)['presentation']);
        $this->assertSame(['fed'], session(AuthenticationContext::SESSION_KEY)['amr']);

        $next = $this->get($outer.'&tab=two')->assertRedirect();
        parse_str((string) parse_url((string) $next->headers->get('Location'), PHP_URL_QUERY), $nextQuery);
        $this->fakeUpstream(['sub' => 'OtherSubject', 'auth_time' => now()->timestamp]);
        $this->upstreamCallback($nextQuery['state'])->assertForbidden()->assertSessionMissing(FederatedSignIn::PENDING_LINK_KEY);
        $this->assertAuthenticatedAs($person);
    }

    public function test_g10_duplicate_issuer_and_advertised_omission_are_refused_before_exchange(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->get('/login/federation/kinship/callback?'.http_build_query([
            'code' => 'synthetic', 'state' => $state, 'iss' => self::ISSUER,
        ]).'&iss='.rawurlencode(self::ISSUER))->assertRedirect('/login')->assertSessionHasErrors('federation');
        $this->assertTokenNeverRequested();

        $provider->forceFill(['callback_issuer_policy' => 'advertised'])->save();
        Http::fake([self::ISSUER.'/.well-known/oauth-authorization-server' => Http::response([
            'issuer' => self::ISSUER, 'authorization_response_iss_parameter_supported' => true,
        ])]);
        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->upstreamCallback($state, null)->assertRedirect('/login')->assertSessionHasErrors('federation');
        $this->assertTokenNeverRequested();
    }

    public function test_g10_another_providers_callback_is_refused_even_if_both_allow_legacy_responses(): void
    {
        $provider = $this->provider();
        $provider->forceFill(['callback_issuer_policy' => 'when_present'])->save();
        $provider->replicate()->forceFill(['key' => 'another', 'issuer' => 'https://another.example.test'])->save();
        $this->rule($provider);
        $person = User::factory()->create();
        $this->link($person, $provider);
        [$state] = $this->startFlow('person@'.self::DOMAIN);
        $this->get('/login/federation/another/callback?'.http_build_query(['state' => $state, 'code' => 'synthetic']))
            ->assertRedirect('/login')->assertSessionHasErrors('federation');
        $this->assertTokenNeverRequested();
        $this->assertGuest();

        [$retry] = $this->startFlow('person@'.self::DOMAIN);
        $this->upstreamCallback($retry, null)->assertRedirect();
        $this->assertAuthenticatedAs($person);
        Http::assertSentCount(2);
    }

    public function test_g10_changed_provider_or_rule_revisions_invalidate_pending_flows(): void
    {
        $provider = $this->provider();
        $rule = $this->rule($provider);
        foreach ([$rule, $provider] as $model) {
            [$state] = $this->startFlow('person@'.self::DOMAIN);
            $model->increment('revision');
            $this->upstreamCallback($state)->assertRedirect('/login')->assertSessionHasErrors('federation');
        }
        $this->assertTokenNeverRequested();
    }

    public function test_g12_advertised_metadata_outage_is_retryable_with_no_redirect(): void
    {
        $provider = $this->provider();
        $provider->forceFill(['callback_issuer_policy' => 'advertised'])->save();
        $this->rule($provider);
        Http::fake([self::ISSUER.'/.well-known/oauth-authorization-server' => Http::failedConnection()]);
        $this->post('/login/continue', ['email' => 'person@'.self::DOMAIN])->assertRedirect();
        $this->post('/login/federation/start')->assertStatus(503)->assertHeader('Retry-After', '60')->assertHeaderMissing('Location');
        $this->assertTokenNeverRequested();
    }

    public function test_g34_a_temporary_outage_and_a_definite_denial_have_different_responses(): void
    {
        $provider = $this->provider();
        $this->rule($provider);
        $link = $this->link(User::factory()->create(), $provider);
        foreach (['/oauth/token', '/api/oauth/user'] as $path) {
            foreach ([503, 403] as $status) {
                Http::swap(new Factory);
                Http::fake([
                    self::ISSUER.$path => Http::response([], $status),
                    self::ISSUER.'/*' => Http::response(['token_type' => 'Bearer', 'access_token' => 'synthetic', 'expires_in' => 300]),
                ]);
                [$state] = $this->startFlow('person@'.self::DOMAIN);
                $response = $this->upstreamCallback($state);
                if ($status === 503) {
                    $response->assertStatus(503)->assertHeader('Retry-After', '60');
                } else {
                    $response->assertRedirect('/login')->assertSessionHasErrors('federation');
                }
                $this->assertGuest();
                $this->assertNull($link->fresh()->retired_at);
                $this->assertNull($link->fresh()->last_authenticated_at);
            }
        }
    }

    public function test_a30_every_new_route_has_a_named_or_prefixed_throttle(): void
    {
        $names = [
            'auth-manager.login.continue', 'auth-manager.login.change-email', 'auth-manager.login.federation.start',
            'auth-manager.login.federation.callback', 'auth-manager.login.federation.link.cancel', 'auth-manager.settings.linked-identities.store',
        ];
        foreach ($names as $name) {
            $route = Route::getRoutes()->getByName($name);
            $this->assertNotNull($route, $name);
            $throttles = array_filter($route->gatherMiddleware(), static fn (mixed $middleware): bool => is_string($middleware) && str_starts_with($middleware, 'throttle:'));
            $this->assertCount(1, $throttles, $name);
            $throttle = array_values($throttles)[0];
            $this->assertTrue(str_starts_with($throttle, 'throttle:auth-manager.') || preg_match('/\Athrottle:\d+,\d+,auth-manager\./', $throttle) === 1, $name);
        }
    }

    public function test_g19_routing_is_throttled_per_address(): void
    {
        $this->rule($this->provider());

        for ($i = 0; $i < 5; $i++) {
            $this->post('/login/continue', ['email' => 'person@'.self::DOMAIN])->assertRedirect('/login')->assertSessionDoesntHaveErrors();
        }
        $this->post('/login/continue', ['email' => 'Person@'.self::DOMAIN])->assertStatus(302)->assertSessionHasErrors('email');
    }

    public function test_the_administrator_payload_shows_the_callback_to_register_upstream(): void
    {
        $this->provider();
        $admin = User::factory()->create(['user_role' => 'admin']);

        $this->actingAs($admin)->getJson('/api/admin/federation')->assertOk()
            ->assertJsonPath('providers.0.redirect_uri', url('/login/federation/kinship/callback'));
    }

    /**
     * Fake the upstream instance's token and identity endpoints.
     *
     * @param  array<string, mixed>  $identity
     */
    private function fakeUpstream(array $identity = []): void
    {
        Http::swap(new Factory);
        Http::fake([
            self::ISSUER.'/oauth/token' => Http::response(['token_type' => 'Bearer', 'access_token' => 'upstream-access-marker', 'refresh_token' => 'upstream-refresh-marker', 'expires_in' => 300]),
            self::ISSUER.'/api/oauth/user' => Http::response([
                'sub' => self::SUBJECT, 'name' => 'Synthetic Person', 'email' => 'person@'.self::DOMAIN, 'email_verified' => true,
                ...$identity,
            ]),
        ]);
    }

    private function assertTokenNeverRequested(): void
    {
        Http::assertNotSent(static fn (HttpRequest $request): bool => str_ends_with($request->url(), '/oauth/token'));
    }

    private function provider(): IdentityProvider
    {
        $provider = new IdentityProvider;
        $provider->forceFill([
            'key' => 'kinship', 'display_name' => 'Kinship Directory', 'type' => 'auth_manager', 'issuer' => self::ISSUER,
            'client_id' => 'synthetic-client', 'client_secret_reference' => 'kinship-upstream', 'enabled' => true,
            'callback_issuer_policy' => 'required',
        ])->save();

        return $provider;
    }

    private function rule(IdentityProvider $provider, bool $enabled = true, string $prompt = 'confirm'): SignInRule
    {
        $rule = new SignInRule;
        $rule->forceFill([
            'identity_provider_id' => $provider->id, 'enabled' => $enabled, 'mode' => 'preferred', 'upstream_prompt' => $prompt,
            'fallback_mode' => 'never', 'fallback_methods' => null, 'refresh_window_days' => 7,
        ])->save();
        DB::table('sign_in_rule_domains')->insert([
            'sign_in_rule_id' => $rule->id, 'domain' => self::DOMAIN, 'alias' => false,
        ]);

        return $rule;
    }

    private function link(User $user, IdentityProvider $provider): LinkedIdentity
    {
        $link = new LinkedIdentity;
        $link->forceFill([
            'user_id' => $user->id, 'identity_provider_id' => $provider->id, 'issuer' => $provider->issuer,
            'upstream_subject' => self::SUBJECT, 'linked_by' => 'admin', 'linked_at' => now(), 'verification_source' => 'administrator',
        ])->save();

        return $link;
    }

    /** @return array{0: string, 1: array<string, string>} the upstream `state` and the authorization request's query */
    private function startFlow(string $email): array
    {
        $this->post('/login/continue', ['email' => $email])->assertRedirect('/login');
        $response = $this->post('/login/federation/start');
        $location = (string) $response->headers->get('Location');
        $this->assertStringStartsWith(self::ISSUER.'/oauth/authorize?', $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);

        return [(string) $query['state'], $query];
    }

    private function upstreamCallback(string $state, ?string $issuer = self::ISSUER): TestResponse
    {
        return $this->get('/login/federation/kinship/callback?'.http_build_query(array_filter(
            ['code' => 'upstream-code', 'state' => $state, 'iss' => $issuer],
            static fn (?string $value): bool => $value !== null,
        )));
    }

    /** @param  array<string, mixed>  $session */
    private function signedIn(User $user, array $session): static
    {
        // The stored row: defaults such as the role exist only once read back from the database.
        $stored = $user->fresh();
        $this->assertInstanceOf(User::class, $stored);

        return $this->actingAs($stored)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $stored->credential_version, ...$session]);
    }

    /** @return array<string, mixed> a recent local credential presentation, as a sign-in records it */
    private function fresh(User $user): array
    {
        return [RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $user->id, 'authenticated_at' => now()->timestamp]];
    }

    private function withoutTokens(string $html): string
    {
        return (string) preg_replace('/name="_token" value="[^"]*"|<meta name="csrf-token" content="[^"]*"/', '', $html);
    }
}
