<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Testing\OpenIdTestIssuer;
use BWH\AuthManager\Http\Middleware\EnforceAuthenticationRequest;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\EmergencyAccessDesignation;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\EmailProof;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderTypes;
use Closure;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request as ClientRequest;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\Mailer\SentMessage;
use Tests\TestCase;

/** The Google Workspace and Microsoft Entra ID types (docs/federation.md), with locally signed tokens. */
class OpenIdProviderTypesTest extends TestCase
{
    use RefreshDatabase;

    private const DOMAIN = 'staff.example.test';

    private const TENANT = '11111111-2222-4333-8444-555555555555';

    private const OTHER_TENANT = '99999999-2222-4333-8444-555555555555';

    private const OID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';

    private const GOOGLE_ISSUER = 'https://accounts.google.com';

    private OpenIdTestIssuer $signer;

    /** @var array<string, mixed> the claims of the next token */
    private array $claims = [];

    /** @var (Closure(): mixed)|null what the provider's key address does instead of answering */
    private ?Closure $keyFailure = null;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        config([
            'auth-manager.federation.enabled' => true,
            'auth-manager.federation.allowed_issuers' => [],
            'auth-manager.federation.client_secrets' => ['upstream' => 'synthetic-secret-value'],
        ]);
        Http::preventStrayRequests();
        $this->signer = OpenIdTestIssuer::fake();
        $keys = Http::get('https://keys.openid.example.test/jwks')->json();
        $token = fn (ClientRequest $request): mixed => Http::response([
            'token_type' => 'Bearer', 'access_token' => 'synthetic-access', 'expires_in' => 300,
            'id_token' => $this->signer->idToken(array_filter($this->claims, static fn (mixed $value): bool => $value !== null)),
        ]);
        $keySet = fn (): mixed => $this->keyFailure === null ? Http::response($keys) : ($this->keyFailure)();
        $authority = 'https://login.microsoftonline.com/'.self::TENANT;
        Http::fake([
            'https://oauth2.googleapis.com/token' => $token,
            'https://www.googleapis.com/oauth2/v3/certs' => $keySet,
            $authority.'/oauth2/v2.0/token' => $token,
            $authority.'/discovery/v2.0/keys' => $keySet,
        ]);
    }

    public function test_a_type_fixes_the_issuer_and_callback_policy_of_its_providers(): void
    {
        $admin = $this->admin();
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->input('google'))->assertCreated()
            ->assertJsonPath('provider.issuer', self::GOOGLE_ISSUER)->assertJsonPath('provider.callback_issuer_policy', 'required');
        $this->recent($admin)->postJson('/api/admin/federation/providers', $this->input('entra'))->assertCreated()
            ->assertJsonPath('provider.issuer', self::entraIssuer())->assertJsonPath('provider.callback_issuer_policy', 'when_present');

        $this->recent($admin)->postJson('/api/admin/federation/providers', ['key' => 'second', 'issuer' => 'https://other.example.test'] + $this->input('google'))
            ->assertUnprocessable()->assertJsonValidationErrors('issuer');
        $this->recent($admin)->patchJson('/api/admin/federation/providers/google', ['callback_issuer_policy' => 'when_present'])
            ->assertUnprocessable()->assertJsonValidationErrors('callback_issuer_policy');

        // A new tenant moves the issuer with it, until someone is linked under the old one.
        $settings = ['type_settings' => ['tenant_id' => self::OTHER_TENANT]];
        $this->recent($admin)->patchJson('/api/admin/federation/providers/entra', $settings)->assertOk()
            ->assertJsonPath('provider.issuer', 'https://login.microsoftonline.com/'.self::OTHER_TENANT.'/v2.0');
        $provider = IdentityProvider::query()->where('key', 'entra')->sole();
        $this->link($provider, self::OID);
        $this->recent($admin)->patchJson('/api/admin/federation/providers/entra', ['type_settings' => ['tenant_id' => self::TENANT]])
            ->assertUnprocessable()->assertJsonValidationErrors('issuer');

        // A second tenant is a second provider; the deployment's allowlist still applies.
        $second = ['key' => 'second', 'type_settings' => ['tenant_id' => self::TENANT]] + $this->input('entra');
        config(['auth-manager.federation.allowed_issuers' => [self::GOOGLE_ISSUER]]);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $second)->assertUnprocessable()->assertJsonValidationErrors('issuer');
        config(['auth-manager.federation.allowed_issuers' => []]);
        $this->recent($admin)->postJson('/api/admin/federation/providers', $second)->assertCreated();
    }

    public function test_a_provider_whose_stored_issuer_is_not_its_types_starts_no_sign_in(): void
    {
        $provider = $this->provider('google');
        $this->assertTrue(app(FederatedSignIn::class)->usable($provider));
        $provider->forceFill(['issuer' => 'https://other.example.test'])->save();
        $this->assertFalse(app(FederatedSignIn::class)->usable($provider));
    }

    /** @param array<string, string> $settings */
    #[DataProvider('refusedSettings')]
    public function test_settings_that_would_widen_who_can_sign_in_are_refused(string $type, array $settings, string $field): void
    {
        $this->recent($this->admin())->postJson('/api/admin/federation/providers', ['type_settings' => $settings] + $this->input($type))
            ->assertUnprocessable()->assertJsonValidationErrors('type_settings.'.$field);
    }

    /** @return array<string, array{string, array<string, string>, string}> */
    public static function refusedSettings(): array
    {
        return [
            'google: none' => ['google', [], 'hosted_domain'],
            'google: any organization' => ['google', ['hosted_domain' => '*'], 'hosted_domain'],
            'google: upper case' => ['google', ['hosted_domain' => 'Staff.Example.Test'], 'hosted_domain'],
            'google: two domains' => ['google', ['hosted_domain' => 'a.example.test,b.example.test'], 'hosted_domain'],
            'entra: none' => ['entra', [], 'tenant_id'],
            'entra: common' => ['entra', ['tenant_id' => 'common'], 'tenant_id'],
            'entra: organizations' => ['entra', ['tenant_id' => 'organizations'], 'tenant_id'],
            'entra: a domain name' => ['entra', ['tenant_id' => 'staff.example.test'], 'tenant_id'],
            'entra: personal accounts' => ['entra', ['tenant_id' => '9188040d-6c67-4c5b-b112-36a304b66dad'], 'tenant_id'],
            'entra: not a date' => ['entra', ['tenant_id' => self::TENANT, 'client_secret_expires_on' => 'soon'], 'client_secret_expires_on'],
        ];
    }

    public function test_a_refused_tenant_says_what_to_enter(): void
    {
        foreach (['AAAAAAAA-2222-4333-8444-555555555555' => 'in lower case', '9188040d-6c67-4c5b-b112-36a304b66dad' => 'personal Microsoft accounts'] as $tenant => $reason) {
            $message = $this->recent($this->admin())->postJson('/api/admin/federation/providers', ['type_settings' => ['tenant_id' => $tenant]] + $this->input('entra'))
                ->assertUnprocessable()->json('message');
            $this->assertStringContainsString($reason, $message);
        }
    }

    #[DataProvider('types')]
    public function test_a_linked_person_signs_in_and_a_disabled_retired_or_unlinked_one_does_not(string $type): void
    {
        $provider = $this->provider($type);
        $this->rule($provider);
        $user = User::factory()->create(['email' => 'person@'.self::DOMAIN]);

        // Unlinked: nobody signs in, and the verified address is kept as evidence only.
        $this->signIn($type)->assertRedirect('/login');
        $this->assertGuest();
        $pending = session(FederatedSignIn::PENDING_LINK_KEY);
        $this->assertSame([self::subject($type), true], [$pending['subject'], $pending['email_verified']]);

        $link = $this->link($provider, self::subject($type), $user);
        $this->signIn($type)->assertRedirect();
        $this->assertAuthenticatedAs($user);
        $this->assertSame([AuthenticationContext::AMR_FEDERATED], session(AuthenticationContext::SESSION_KEY)['amr'] ?? null);
        $this->assertNotNull($provider->fresh()?->tested_at);

        $this->startOver();
        $user->forceFill(['disabled_at' => now()])->save();
        $this->assertFalse($user->fresh()?->canLogin());
        $this->signIn($type)->assertSessionHasErrors('federation');
        $this->assertGuest();

        $user->forceFill(['disabled_at' => null])->save();
        $link->forceFill(['user_id' => null, 'former_user_id' => $user->id, 'retired_at' => now(), 'retired_reason' => 'unlinked'])->save();
        $this->signIn($type)->assertSessionHasErrors('federation');
        $this->assertGuest();
        $this->assertNull(session(FederatedSignIn::PENDING_LINK_KEY));
    }

    #[DataProvider('keyFailures')]
    public function test_a_failed_key_fetch_can_be_retried_and_changes_no_account(string $type, Closure $failure): void
    {
        $provider = $this->provider($type);
        $this->rule($provider);
        $user = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $before = $this->stored();

        // Unlinked: an identity that nobody could verify is not kept as linking evidence.
        $this->keyFailure = $failure;
        $this->signIn($type)->assertServiceUnavailable()->assertHeader('Retry-After', '60');
        $this->assertGuest();
        $this->assertNull(session(FederatedSignIn::PENDING_LINK_KEY));
        $this->assertSame($before, $this->stored());

        $this->link($provider, self::subject($type), $user);
        $before = $this->stored();
        $this->signIn($type)->assertServiceUnavailable()->assertHeader('Retry-After', '60');
        $this->assertGuest();
        $this->assertSame($before, $this->stored());
        $this->assertSame(2, AuthAuditLog::query()->where('reason', 'Federated sign-in failed: upstream unavailable')->count());

        $this->keyFailure = null;
        $this->signIn($type)->assertRedirect();
        $this->assertAuthenticatedAs($user);
    }

    /** @return array<string, array{string, Closure(): mixed}> */
    public static function keyFailures(): array
    {
        $cases = [];
        foreach (array_keys(self::types()) as $type) {
            $cases[$type.': an error'] = [$type, static fn (): mixed => Http::response('', 500)];
            $cases[$type.': not a key set'] = [$type, static fn (): mixed => Http::response('<html></html>')];
            $cases[$type.': no connection'] = [$type, static fn (): mixed => throw new ConnectionException('Synthetic failure')];
        }

        return $cases;
    }

    /** @return array<string, array{string}> */
    public static function types(): array
    {
        return ['google' => ['google'], 'entra' => ['entra']];
    }

    /** @param array<string, mixed> $claims */
    #[DataProvider('refusedTokens')]
    public function test_a_token_that_is_not_a_members_is_refused_even_when_linked(string $type, array $claims, string $audit): void
    {
        $provider = $this->provider($type);
        $this->rule($provider);
        $this->link($provider, self::subject($type), User::factory()->create(['email' => 'person@'.self::DOMAIN]));
        $this->signIn($type, $claims)->assertRedirect('/login')->assertSessionHasErrors('federation');
        $this->assertGuest();
        $this->assertNull(session(FederatedSignIn::PENDING_LINK_KEY));
        $this->assertStringContainsString($audit, (string) AuthAuditLog::query()->get()->toJson());
    }

    public function test_a_google_rule_for_one_address_admits_that_address_alone(): void
    {
        $provider = $this->provider('google');
        $this->rule($provider);
        DB::table('sign_in_rule_domains')->update(['domain' => 'person@'.self::DOMAIN]);

        $this->signIn('google', ['email' => 'Person@'.self::DOMAIN])->assertSessionHasNoErrors();
        $this->assertNotNull(session(FederatedSignIn::PENDING_LINK_KEY));
        session()->forget(FederatedSignIn::PENDING_LINK_KEY);
        $this->signIn('google', ['email' => 'other@'.self::DOMAIN])->assertSessionHasErrors('federation');
        $this->assertNull(session(FederatedSignIn::PENDING_LINK_KEY));
        // A personal account is still outside the Workspace, whatever the rule names.
        $this->signIn('google', ['email' => 'person@'.self::DOMAIN, 'hd' => null])->assertSessionHasErrors('federation');
    }

    /** @return array<string, array{string, array<string, mixed>, string}> */
    public static function refusedTokens(): array
    {
        $outside = 'outside the Google Workspace';
        $guest = 'Entra guest account';
        $token = 'id_token_invalid';

        return [
            'google: a consumer account with an address in the domain' => ['google', ['hd' => null], $outside],
            'google: another Workspace' => ['google', ['hd' => 'other.example.test'], $outside],
            'google: hd is not a string' => ['google', ['hd' => [self::DOMAIN]], $outside],
            'google: an address outside the rule' => ['google', ['email' => 'person@elsewhere.example.test'], 'the rule does not name'],
            'google: another nonce' => ['google', ['nonce' => 'synthetic-other-nonce'], $token],
            'google: another issuer' => ['google', ['iss' => 'https://other.example.test'], $token],
            'entra: another tenant' => ['entra', ['tid' => self::OTHER_TENANT], 'outside the Entra tenant'],
            'entra: no tenant' => ['entra', ['tid' => null], 'outside the Entra tenant'],
            'entra: another tenant\'s issuer' => ['entra', ['iss' => 'https://login.microsoftonline.com/'.self::OTHER_TENANT.'/v2.0'], $token],
            'entra: another nonce' => ['entra', ['nonce' => 'synthetic-other-nonce'], $token],
            'entra: a guest by idp' => ['entra', ['idp' => 'https://sts.windows.net/'.self::OTHER_TENANT.'/'], $guest],
            'entra: a guest with a personal account' => ['entra', ['idp' => 'live.com'], $guest],
            'entra: a guest by acct' => ['entra', ['acct' => 1], $guest],
            'entra: no oid' => ['entra', ['oid' => null], 'unusable identity'],
            'entra: oid is not a GUID' => ['entra', ['oid' => 'person'], 'unusable identity'],
            'google: no email' => ['google', ['email' => null], 'no usable account'],
            'entra: no email' => ['entra', ['email' => null], 'no usable account'],
        ];
    }

    /** @param array<string, mixed> $claims */
    #[DataProvider('unprovedAddresses')]
    public function test_an_unproved_address_is_never_linking_evidence(string $type, array $claims): void
    {
        $this->rule($this->provider($type));
        $this->signIn($type, $claims)->assertRedirect('/login');
        $this->assertFalse(session(FederatedSignIn::PENDING_LINK_KEY)['email_verified']);
    }

    /** @return array<string, array{string, array<string, mixed>}> */
    public static function unprovedAddresses(): array
    {
        return [
            'google: not verified' => ['google', ['email_verified' => false]],
            'google: a string' => ['google', ['email_verified' => 'true']],
            'entra: no xms_edov, whatever email_verified says' => ['entra', ['xms_edov' => null, 'email_verified' => true]],
            'entra: not verified' => ['entra', ['xms_edov' => false]],
        ];
    }

    public function test_an_entra_member_may_carry_home_tenant_claims(): void
    {
        $provider = $this->provider('entra');
        $this->rule($provider);
        $user = $this->link($provider, self::OID)->user_id;
        $this->signIn('entra', ['idp' => 'https://sts.windows.net/'.self::TENANT.'/', 'acct' => 0])->assertRedirect();
        $this->assertAuthenticated();
        $this->assertSame($user, auth()->id());
    }

    public function test_the_authorization_request_carries_the_types_hints(): void
    {
        $this->rule($this->provider('google'));
        $location = $this->start();
        $this->assertStringStartsWith('https://accounts.google.com/o/oauth2/v2/auth?', $location);
        $query = self::parameters($location);
        $this->assertSame([self::DOMAIN, 'select_account', 'openid email profile'], [$query['hd'], $query['prompt'], $query['scope']]);
        $this->assertArrayNotHasKey('claims', $query);
        $this->assertArrayNotHasKey('login_hint', $query);
        $this->assertSame(1, substr_count($location, 'prompt='));
    }

    #[DataProvider('types')]
    public function test_a_sign_in_that_must_be_fresh_needs_a_recent_auth_time(string $type): void
    {
        $provider = $this->provider($type);
        $this->rule($provider);
        $user = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $this->link($provider, self::subject($type), $user);

        foreach ([null, now()->subHour()->timestamp] as $time) {
            $location = $this->start(fresh: true);
            $query = self::parameters($location);
            $this->assertSame($type === 'google' ? 'select_account' : 'login', $query['prompt']);
            $this->assertSame(1, substr_count($location, 'prompt='));
            $this->assertSame($type === 'google', isset($query['claims']));
            $this->upstreamCallback($type, $query, ['auth_time' => $time])->assertSessionHasErrors('federation');
            $this->assertGuest();
        }
        $this->assertStringContainsString('authentication_requirement_unmet', (string) AuthAuditLog::query()->get()->toJson());

        $this->upstreamCallback($type, self::parameters($this->start(fresh: true)), ['auth_time' => now()->timestamp])->assertRedirect();
        $this->assertAuthenticatedAs($user);
    }

    #[DataProvider('types')]
    public function test_after_a_local_sign_out_the_person_is_asked_again_without_needing_auth_time(string $type): void
    {
        $provider = $this->provider($type);
        $this->rule($provider);
        $user = User::factory()->create(['email' => 'person@'.self::DOMAIN]);
        $this->link($provider, self::subject($type), $user);
        $this->signIn($type)->assertRedirect();
        $this->post('/logout');
        $this->assertGuest();

        $query = self::parameters($this->start());
        $this->assertSame($type === 'google' ? 'select_account' : 'login', $query['prompt']);
        $this->upstreamCallback($type, $query, ['auth_time' => null])->assertRedirect();
        $this->assertAuthenticatedAs($user);
    }

    public function test_a_required_google_rule_still_needs_an_emergency_administrator(): void
    {
        $provider = $this->provider('google');
        $provider->forceFill(['tested_at' => now()])->save();
        $input = [
            'provider' => 'google', 'applies_to' => [self::DOMAIN], 'enabled' => true, 'mode' => 'required',
            'upstream_prompt' => 'confirm', 'fallback_mode' => 'never', 'fallback_methods' => [],
        ];
        $this->recent($this->admin())->postJson('/api/admin/federation/rules', $input)->assertUnprocessable()->assertJsonValidationErrors('mode');
    }

    public function test_security_contacts_are_mailed_before_a_client_secret_expires(): void
    {
        config(['auth-manager.security_alerts.recipients' => ['security@example.test']]);
        config(['mail.default' => 'array']);
        $provider = $this->provider('entra');
        $sent = static fn (): int => count(Mail::mailer('array')->getSymfonyTransport()->messages());

        foreach ([['2030-01-31', 1], ['2030-01-30', 1], ['2030-01-02', 2], ['2030-01-01', 3], ['2029-12-31', 3]] as [$date, $expected]) {
            $this->travelTo('2030-01-01 09:10:00');
            $provider->forceFill(['type_settings' => ['tenant_id' => self::TENANT, 'client_secret_expires_on' => $date]])->save();
            $this->artisan('auth-manager:federation-secret-expiry')->assertSuccessful();
            $this->assertSame($expected, $sent(), $date);
        }
        $body = (string) Mail::mailer('array')->getSymfonyTransport()->messages()->first()?->getOriginalMessage()->getTextBody();
        $this->assertStringContainsString('in 30 days (Jan 31, 2030)', $body);
        $this->assertStringNotContainsString('synthetic-secret-value', $body);

        $provider->forceFill(['enabled' => false, 'type_settings' => ['tenant_id' => self::TENANT, 'client_secret_expires_on' => '2030-01-31']])->save();
        $this->artisan('auth-manager:federation-secret-expiry')->assertSuccessful();
        $this->assertSame(3, $sent());
    }

    public function test_the_administrator_sees_the_redirect_uri_before_saving_and_the_expiry_after(): void
    {
        $this->provider('entra', ['type_settings' => ['tenant_id' => self::TENANT, 'client_secret_expires_on' => '2030-01-31']]);
        $response = $this->recent($this->admin())->getJson('/api/admin/federation')->assertOk()
            ->assertJsonPath('providers.0.client_secret_expires_on', '2030-01-31');
        $this->assertSame($response->json('providers.0.redirect_uri'), str_replace('{key}', 'entra', $response->json('redirect_uri_template')));
        $this->assertSame(['auth_manager', 'google', 'entra'], array_column($response->json('provider_types'), 'key'));
    }

    public function test_b12_an_automatic_link_is_audited_emailed_to_the_owner_and_removes_no_sign_in_method(): void
    {
        [$user, $rule] = $this->automaticLinking();
        $user->forceFill(['email' => 'Person@'.self::DOMAIN])->save();
        $before = $user->fresh()?->getAttributes();

        // The account is found whatever the capitals, and upstream roles and groups mean nothing here (G8).
        $this->signIn('google', ['groups' => ['admin'], 'roles' => ['admin']])->assertRedirect();
        $this->assertAuthenticatedAs($user);
        $link = LinkedIdentity::query()->sole();
        $this->assertSame([$user->id, 'auto', 'upstream_sign_in', self::subject('google'), 'person@'.self::DOMAIN], [
            $link->user_id, $link->linked_by, $link->verification_source, $link->upstream_subject, $link->verified_email]);
        $this->assertNotNull($link->last_authenticated_at);

        $audit = AuthAuditLog::query()->where('event', 'linked_identity_bound')->sole();
        $this->assertSame([$user->id, $user->id, 'auto', $rule->id], [
            (int) $audit->user_id, (int) $audit->acting_user_id, $audit->metadata['linked_by'], $audit->metadata['sign_in_rule_id']]);
        $this->assertStringNotContainsString(self::subject('google'), $audit->toJson());

        // G41: the notice names the provider and nothing of the upstream identity.
        $message = $this->mailed()->sole()->getOriginalMessage();
        $this->assertSame('Person@'.self::DOMAIN, $message->getTo()[0]->getAddress());
        foreach ([$message->getTextBody(), $message->getHtmlBody()] as $body) {
            $this->assertStringContainsString('Synthetic google', (string) $body);
            $this->assertStringNotContainsString(self::subject('google'), (string) $body);
            $this->assertStringNotContainsString('Synthetic Person', (string) $body);
            $this->assertStringNotContainsString(self::DOMAIN, (string) $body);
        }
        $this->assertSame([OutboundMailMessage::KIND_AUTOMATIC_LINK_NOTICE], OutboundMailMessage::query()->pluck('kind')->all());
        $this->assertContains(OutboundMailMessage::KIND_AUTOMATIC_LINK_NOTICE, OutboundMailMessage::ACCOUNT_KINDS);

        // The password, the roles, the local proof of the address and the credential generation stay.
        $ignored = array_flip(['last_login_date', 'updated_at']);
        $this->assertSame(array_diff_key($before, $ignored), array_diff_key((array) $user->fresh()?->getAttributes(), $ignored));

        // From then on it is an ordinary link: nothing is linked or mailed again, even without `email_verified`.
        $this->startOver();
        $this->signIn('google', ['email_verified' => false])->assertRedirect();
        $this->assertAuthenticatedAs($user);
        $this->assertSame(1, LinkedIdentity::query()->count());
        $this->assertCount(1, $this->mailed());
        $this->get('/settings')->assertOk()->assertSee('Linked automatically at first sign-in');
    }

    /**
     * @param  Closure(self, User, SignInRule): mixed  $break  makes one condition fail
     * @param  array<string, mixed>  $claims
     */
    #[DataProvider('unmetConditions')]
    public function test_b11_nothing_links_automatically_unless_every_condition_holds(Closure $break, array $claims = [], bool $refused = false): void
    {
        [$user, $rule] = $this->automaticLinking();
        $break($this, $user, $rule);
        $links = LinkedIdentity::query()->get()->toJson();

        $response = $this->signIn('google', $claims)->assertRedirect('/login');
        $this->assertGuest();
        $this->assertSame($links, LinkedIdentity::query()->get()->toJson());
        $this->assertCount(0, $this->mailed());
        // Otherwise the person can still sign in here and link it themselves, as before.
        $refused ? $response->assertSessionHasErrors('federation') : $response->assertSessionHasNoErrors();
        $this->assertSame(! $refused, session()->has(FederatedSignIn::PENDING_LINK_KEY));
    }

    /** @return array<string, array{0: Closure, 1?: array<string, mixed>, 2?: bool}> */
    public static function unmetConditions(): array
    {
        $nothing = static fn (): null => null;
        $user = static fn (array $values): Closure => static fn (self $test, User $user) => DB::table('users')->where('id', $user->id)->update($values);

        return [
            'the deployment does not allow it' => [static fn () => config(['auth-manager.federation.automatic_linking' => false])],
            'the rule does not opt in' => [static fn (self $test, User $user, SignInRule $rule) => $rule->forceFill(['automatic_linking' => false])->save()],
            'hd is another Workspace' => [$nothing, ['hd' => 'other.example.test'], true],
            'no hd' => [$nothing, ['hd' => null], true],
            'Google did not verify the address' => [$nothing, ['email_verified' => false]],
            'Google\'s proof is not a boolean' => [$nothing, ['email_verified' => 'true']],
            'the local address is not proven' => [$user(['email_verified_at' => null])],
            'mail to the local address bounced' => [$user(['email_bounced_at' => '2026-01-01 00:00:00'])],
            'no account holds the address' => [$user(['email' => 'someone@'.self::DOMAIN, 'email_key' => 'someone@'.self::DOMAIN])],
            'the account is disabled' => [$user(['disabled_at' => '2026-01-01 00:00:00'])],
            'the account is deleted' => [$user(['deleted_at' => '2026-01-01 00:00:00'])],
            'the account is a provider administrator' => [$user(['user_role' => 'user,admin'])],
            'the account is a test login' => [$user(['is_test_login' => true, 'test_login_expires_at' => '2099-01-01 00:00:00'])],
            'the account has emergency access' => [static fn (self $test, User $user) => EmergencyAccessDesignation::query()->create(['user_id' => $user->id, 'designated_at' => now()])],
            // G1: the address was reissued upstream to someone with another subject.
            'the account is already linked there' => [static fn (self $test, User $user, SignInRule $rule) => $test->link($rule->provider, 'the-former-holder', $user)],
            'the account was linked there before' => [static fn (self $test, User $user, SignInRule $rule) => $test->retire($test->link($rule->provider, 'the-former-holder', $user))],
            'the account was linked there before the provider was deleted' => [static fn (self $test, User $user, SignInRule $rule) => $test->retire($test->link($rule->provider, 'the-former-holder', $user))->forceFill(['identity_provider_id' => null])->save()],
            'the identity was linked before' => [static fn (self $test, User $user, SignInRule $rule) => $test->retire($test->link($rule->provider, self::subject('google'))), [], true],
        ];
    }

    public function test_an_entra_identity_is_never_linked_automatically(): void
    {
        [$user] = $this->automaticLinking('entra');
        $this->signIn('entra')->assertRedirect('/login');
        $this->assertGuest();
        $this->assertDatabaseCount('linked_identities', 0);
        $this->assertNotNull(session(FederatedSignIn::PENDING_LINK_KEY));
    }

    public function test_the_rule_that_covers_the_address_google_returned_decides(): void
    {
        [$user, $rule] = $this->automaticLinking();
        // The account is the one Google proved, never the one whose address was typed.
        $other = User::factory()->create(['email' => 'other@'.self::DOMAIN]);
        $this->signIn('google', ['email' => 'other@'.self::DOMAIN])->assertRedirect();
        $this->assertAuthenticatedAs($other);
        $this->startOver();

        // An address with a rule of its own is not covered by its domain's opt-in.
        $own = SignInRule::query()->create(['identity_provider_id' => $rule->identity_provider_id, 'enabled' => true, 'mode' => 'preferred', 'upstream_prompt' => 'confirm', 'fallback_mode' => 'never']);
        DB::table('sign_in_rule_domains')->insert(['sign_in_rule_id' => $own->id, 'domain' => 'third@'.self::DOMAIN, 'alias' => false]);
        User::factory()->create(['email' => 'third@'.self::DOMAIN]);
        $this->signIn('google', ['email' => 'third@'.self::DOMAIN, 'sub' => '100000000000000000002'])->assertRedirect('/login');
        $this->assertGuest();
        $this->assertSame([$other->id], LinkedIdentity::query()->pluck('user_id')->all());
        $this->assertNotContains($user->id, LinkedIdentity::query()->pluck('user_id')->all());
    }

    public function test_g2_a_changed_address_links_only_once_it_is_proven_again(): void
    {
        [$user] = $this->automaticLinking();
        $user->forceFill(['email' => 'former@'.self::DOMAIN])->save();
        $this->recent($this->admin())->patchJson('/api/admin/users/'.$user->id.'/email', ['email' => 'person@'.self::DOMAIN])->assertOk();
        $this->startOver();

        $this->signIn('google')->assertRedirect('/login');
        $this->assertGuest();
        $this->assertDatabaseCount('linked_identities', 0);

        $this->startOver();
        app(EmailProof::class)->proveCurrentAddress($user->fresh());
        $this->signIn('google')->assertRedirect();
        $this->assertAuthenticatedAs($user);
    }

    public function test_an_automatic_link_satisfies_a_required_rule_and_stands_when_its_notice_cannot_be_sent(): void
    {
        [$user, $rule] = $this->automaticLinking();
        $rule->forceFill(['mode' => 'required'])->save();
        config(['mail.default' => 'synthetic-missing']);
        $this->signIn('google')->assertRedirect();
        $this->assertAuthenticatedAs($user);
        $this->get('/settings')->assertOk();
        $this->assertSame('auto', LinkedIdentity::query()->sole()->linked_by);
    }

    public function test_a11_a_rule_opts_in_only_where_the_deployment_and_the_type_allow_it(): void
    {
        $admin = $this->admin();
        $google = $this->provider('google');
        $this->provider('entra');
        $input = ['provider' => 'google', 'applies_to' => [self::DOMAIN], 'enabled' => true, 'mode' => 'preferred',
            'upstream_prompt' => 'confirm', 'fallback_mode' => 'never', 'automatic_linking' => true];
        $rules = '/api/admin/federation/rules';

        // Locked: a forged request is refused, not ignored.
        $this->recent($admin)->postJson($rules, $input)->assertUnprocessable()->assertJsonValidationErrors('automatic_linking');
        $id = $this->recent($admin)->postJson($rules, ['automatic_linking' => false] + $input)->assertCreated()
            ->assertJsonPath('rule.automatic_linking', false)->json('rule.id');
        $this->recent($admin)->patchJson($rules.'/'.$id, ['automatic_linking' => true])->assertUnprocessable()->assertJsonValidationErrors('automatic_linking');
        $this->getJson('/api/admin/federation')->assertOk()->assertJsonPath('deployment.automatic_linking', false);

        config(['auth-manager.federation.automatic_linking' => true]);
        $this->getJson('/api/admin/federation')->assertOk()->assertJsonPath('deployment.automatic_linking', true)
            ->assertJsonPath('provider_types.*.automatic_linking', [false, true, false]);
        $this->get('/admin/federation')->assertOk()->assertSee('Allowed per rule · Locked');
        $this->recent($admin)->postJson($rules, ['provider' => 'entra', 'applies_to' => ['other.example.test']] + $input)
            ->assertUnprocessable()->assertJsonValidationErrors('automatic_linking');
        $this->recent($admin)->patchJson($rules.'/'.$id, ['automatic_linking' => true])->assertOk()->assertJsonPath('rule.automatic_linking', true);
        $this->assertContains('automatic_linking', AuthAuditLog::query()->where('event', 'sign_in_rule_updated')->sole()->metadata['changed_fields']);
        $this->recent($admin)->patchJson($rules.'/'.$id, ['provider' => 'entra'])->assertUnprocessable()->assertJsonValidationErrors('automatic_linking');

        // Locked again, the rule keeps its choice through other changes, and can still be turned off.
        config(['auth-manager.federation.automatic_linking' => false]);
        $this->recent($admin)->patchJson($rules.'/'.$id, ['refresh_window_days' => 8])->assertOk()->assertJsonPath('rule.automatic_linking', true);
        $this->recent($admin)->patchJson($rules.'/'.$id, ['automatic_linking' => false])->assertOk()->assertJsonPath('rule.automatic_linking', false);
        $this->assertSame($google->id, SignInRule::query()->sole()->identity_provider_id);
    }

    /** @return array{User, SignInRule} every condition for linking `person@` automatically */
    private function automaticLinking(string $type = 'google'): array
    {
        config(['auth-manager.federation.automatic_linking' => true, 'mail.default' => 'array']);
        $rule = $this->rule($this->provider($type));
        $rule->forceFill(['automatic_linking' => true])->save();
        // A local administrator with emergency access, so that the rule may be required.
        EmergencyAccessDesignation::query()->create(['user_id' => $this->admin()->id, 'designated_at' => now()]);

        return [User::factory()->create(['email' => 'person@'.self::DOMAIN, 'user_role' => 'user']), $rule];
    }

    private function retire(LinkedIdentity $link): LinkedIdentity
    {
        $link->forceFill(['former_user_id' => $link->user_id, 'user_id' => null, 'retired_at' => now(), 'retired_reason' => 'unlinked'])->save();

        return $link;
    }

    /** @return Collection<int, SentMessage> */
    private function mailed(): Collection
    {
        return Mail::mailer('array')->getSymfonyTransport()->messages();
    }

    /** @param array<string, mixed> $claims */
    private function signIn(string $type, array $claims = []): TestResponse
    {
        return $this->upstreamCallback($type, self::parameters($this->start()), $claims);
    }

    /** @return string the authorization URL */
    private function start(bool $fresh = false): string
    {
        $this->post('/login/continue', ['email' => 'person@'.self::DOMAIN])->assertRedirect('/login');
        if ($fresh) {
            session()->put(EnforceAuthenticationRequest::SESSION_KEY, ['subject' => null]);
        }

        return (string) $this->post('/login/federation/start')->headers->get('Location');
    }

    /**
     * @param  array<string, string>  $query  the authorization request's
     * @param  array<string, mixed>  $claims
     */
    private function upstreamCallback(string $type, array $query, array $claims = []): TestResponse
    {
        $issuer = $type === 'google' ? self::GOOGLE_ISSUER : self::entraIssuer();
        $now = now()->timestamp;
        $this->claims = [
            'iss' => $issuer, 'aud' => $query['client_id'], 'iat' => $now, 'exp' => $now + 300, 'nonce' => $query['nonce'],
            'name' => 'Synthetic Person', 'email' => 'person@'.self::DOMAIN,
            ...($type === 'google'
                ? ['sub' => self::subject($type), 'hd' => self::DOMAIN, 'email_verified' => true]
                : ['sub' => 'synthetic-pairwise-subject', 'oid' => self::OID, 'tid' => self::TENANT, 'xms_edov' => true]),
            ...$claims,
        ];

        return $this->get('/login/federation/'.$type.'/callback?'.http_build_query([
            'code' => 'synthetic-code', 'state' => $query['state'], ...($type === 'google' ? ['iss' => $issuer] : []),
        ]));
    }

    /** @return array<string, string> */
    private static function parameters(string $url): array
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        return $query;
    }

    private static function subject(string $type): string
    {
        return $type === 'google' ? '100000000000000000001' : self::OID;
    }

    private static function entraIssuer(): string
    {
        return 'https://login.microsoftonline.com/'.self::TENANT.'/v2.0';
    }

    /** @return array<string, mixed> */
    private function input(string $type): array
    {
        return [
            'key' => $type, 'display_name' => 'Synthetic '.$type, 'type' => $type,
            'type_settings' => $type === 'google' ? ['hosted_domain' => self::DOMAIN] : ['tenant_id' => self::TENANT],
            'client_id' => 'synthetic-client', 'client_secret_reference' => 'upstream', 'enabled' => true,
        ];
    }

    /** @param array<string, mixed> $overrides */
    private function provider(string $type, array $overrides = []): IdentityProvider
    {
        $types = app(ProviderTypes::class);
        $input = [...$this->input($type), ...$overrides];
        $adapter = $types->find($type);
        $this->assertNotNull($adapter);

        return IdentityProvider::query()->forceCreate([
            ...$input,
            'issuer' => $types->issuer($adapter, $input['type_settings']),
            'callback_issuer_policy' => $adapter->callbackIssuerPolicy(),
        ])->refresh();
    }

    private function rule(IdentityProvider $provider): SignInRule
    {
        $rule = SignInRule::query()->create(['identity_provider_id' => $provider->id, 'enabled' => true, 'mode' => 'preferred', 'upstream_prompt' => 'confirm', 'fallback_mode' => 'never']);
        DB::table('sign_in_rule_domains')->insert(['sign_in_rule_id' => $rule->id, 'domain' => self::DOMAIN, 'alias' => false]);

        return $rule;
    }

    private function link(IdentityProvider $provider, string $subject, ?User $user = null): LinkedIdentity
    {
        return LinkedIdentity::query()->forceCreate([
            'user_id' => ($user ?? User::factory()->create())->id, 'identity_provider_id' => $provider->id, 'issuer' => $provider->issuer,
            'upstream_subject' => $subject, 'linked_by' => 'admin', 'linked_at' => now(), 'verification_source' => 'administrator',
        ]);
    }

    /** @return array<string, string> every table's rows, other than the audit log's, which records the failure */
    private function stored(): array
    {
        $tables = array_diff(Schema::getTableListing(schemaQualified: false), [(new AuthAuditLog)->getTable()]);

        return array_map(static fn (string $table): string => DB::table($table)->get()->toJson(), array_combine($tables, $tables));
    }

    private function startOver(): void
    {
        auth()->logout();
        session()->flush();
    }

    private function admin(): User
    {
        return User::factory()->create(['user_role' => 'admin']);
    }

    private function recent(User $actor): static
    {
        return $this->actingAs($actor)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $actor->credential_version,
            RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $actor->id, 'authenticated_at' => now()->timestamp],
        ]);
    }
}
