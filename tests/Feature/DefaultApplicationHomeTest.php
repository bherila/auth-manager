<?php

namespace Tests\Feature;

use BWH\Auth\Mail\TwoFactorLoginMail;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Support\RelyingApplications;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Sleep;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

final class DefaultApplicationHomeTest extends TestCase
{
    use RefreshDatabase;

    private User $user;

    private PassportClient $client;

    private RegisteredApplication $application;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Mail::fake();
        Sleep::fake();
        config(['application-registry.launch_enabled' => true,
            'application-registry.default_application' => 'example-app']);
        $this->user = User::factory()->create(['user_role' => 'user', 'password' => 'synthetic-password']);
        $this->client = PassportClient::create(['id' => (string) Str::uuid(), 'name' => 'Example Application',
            'secret' => 'synthetic-secret', 'redirect_uris' => ['https://app.example.test/oauth/callback'],
            'grant_types' => ['authorization_code'], 'revoked' => false]);
        $this->application = RegisteredApplication::create(['key' => 'example-app', 'name' => 'Example Application',
            'launch_url' => 'https://app.example.test/auth/redirect', 'enabled' => true]);
        $this->application->clients()->attach($this->client);
        app(OAuthClientGrantService::class)->grant((string) $this->user->id, (string) $this->client->id);
    }

    public function test_non_admin_home_starts_the_granted_application_sso_flow(): void
    {
        // Grants use the row id even when the external subject is opaque.
        $this->user->getConnection()->table('users')->where('id', $this->user->id)->update(['subject' => (string) Str::ulid()]);
        $this->actingAs($this->user->fresh())->get('/?return_url=https://attacker.example.test&default_application=other')
            ->assertRedirect($this->application->launch_url);
    }

    public function test_guests_still_see_the_sign_in_page(): void
    {
        $this->get('/')->assertOk()->assertViewIs('welcome')->assertSee('Sign in');
    }

    public function test_access_denial_returns_to_the_launcher_without_relaunching_the_default_application(): void
    {
        $this->actingAs($this->user)
            ->get('/applications?access_denied=1&return=https://attacker.example.test')
            ->assertOk()->assertViewIs('welcome')
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertSee('That application is not available to this account.')
            ->assertSee('href="https://app.example.test/auth/redirect"', false)
            ->assertDontSee('https://attacker.example.test');

        $this->assertAuthenticatedAs($this->user);
    }

    public function test_signed_out_launcher_visitors_sign_in_then_return_to_the_launcher(): void
    {
        config(['auth-manager.sign_in.code_after_password' => false]);
        $this->get('/applications')->assertRedirect('/login');
        $this->post('/login', ['email' => $this->user->email, 'password' => 'synthetic-password'])
            ->assertRedirect(url('/applications'));
        $this->get('/applications')->assertOk()->assertViewIs('welcome');
        $this->assertAuthenticatedAs($this->user);
    }

    public function test_the_launcher_rechecks_a_new_application_grant_on_the_next_visit(): void
    {
        $grants = app(OAuthClientGrantService::class);
        $grants->revoke((string) $this->user->id, (string) $this->client->id);
        $this->actingAs($this->user)->get('/applications')
            ->assertOk()->assertDontSee('data-launcher-app="example-app"', false);

        $grants->grant((string) $this->user->id, (string) $this->client->id);
        $this->get('/applications')->assertOk()
            ->assertSee('data-launcher-app="example-app"', false);
    }

    public function test_default_launch_is_independent_of_legacy_navigation_mode(): void
    {
        config(['application-registry.launch_enabled' => false]);
        $applications = app(RelyingApplications::class);
        $before = $applications->forSubject((string) $this->user->id);
        $this->assertSame('https://app.example.test/auth/redirect', $before[0]['url']);
        $this->actingAs($this->user)->get('/')->assertRedirect($this->application->launch_url);
        $this->assertSame($before, $applications->forSubject((string) $this->user->id));
        $this->assertFalse(config('application-registry.launch_enabled'));
    }

    #[DataProvider('administratorRoles')]
    public function test_provider_administrators_keep_the_provider_home(string $roles): void
    {
        $this->user->update(['user_role' => $roles]);
        $this->actingAs($this->user)->get('/')->assertOk()->assertViewIs('welcome')->assertSee('Directory administration');
    }

    public static function administratorRoles(): array
    {
        return [['admin'], ['user,admin']];
    }

    #[DataProvider('unavailableDestinations')]
    public function test_default_launch_never_creates_or_bypasses_access(string $state): void
    {
        match ($state) {
            'unset' => config(['application-registry.default_application' => null]),
            'unknown' => config(['application-registry.default_application' => 'missing']),
            'ungranted' => DB::table('oauth_client_grants')->where('subject', (string) $this->user->id)->delete(),
            'disabled-app' => $this->application->update(['enabled' => false]),
            'unmapped' => $this->application->clients()->detach(),
            'revoked-client' => $this->client->update(['revoked' => true]),
            'dynamic-client' => $this->client->forceFill(['dynamically_registered_at' => now()])->save(),
            'wrong-grant-type' => $this->client->update(['grant_types' => ['client_credentials']]),
            'disabled-user' => $this->user->update(['disabled_at' => now()]),
        };
        $before = DB::table('oauth_client_grants')->count();
        $this->actingAs($this->user)->get('/')->assertOk()->assertViewIs('welcome');
        $this->assertSame($before, DB::table('oauth_client_grants')->count());
    }

    public static function unavailableDestinations(): array
    {
        return array_map(static fn (string $state): array => [$state], [
            'unset', 'unknown', 'ungranted', 'disabled-app', 'unmapped',
            'revoked-client', 'dynamic-client', 'wrong-grant-type', 'disabled-user',
        ]);
    }

    public function test_the_home_launcher_shows_granted_applications_with_icons_or_a_generic_glyph(): void
    {
        config(['application-registry.default_application' => null]);
        $this->application->update(['icon_url' => 'https://app.example.test/icon-192.png']);
        $plain = $this->registeredApplication('plain-app', 'Plain Application', 'https://plain.example.test');
        $hidden = $this->registeredApplication('hidden-app', 'Hidden Application', 'https://hidden.example.test', grant: false);

        $response = $this->actingAs($this->user)->get('/')->assertOk()->assertViewIs('welcome')
            ->assertSee('Your applications');
        $html = $response->getContent();

        $this->assertStringContainsString('href="https://app.example.test/auth/redirect" data-launcher-app="example-app"', $html);
        $this->assertStringContainsString('src="https://app.example.test/icon-192.png"', $html);
        $this->assertStringContainsString('referrerpolicy="no-referrer"', $html);
        $this->assertStringContainsString('href="https://plain.example.test" data-launcher-app="plain-app"', $html);
        // Every tile carries the generic glyph; only the one with an icon layers an image over it.
        $this->assertSame(2, substr_count($html, 'data-launcher-app='));
        $this->assertSame(1, substr_count($html, 'data-launcher-icon'));
        $this->assertStringNotContainsString($hidden->launch_url, $html);
        $this->assertSame(['Example Application', 'Plain Application'],
            array_column($response->viewData('applications'), 'name'));
        $this->assertNull($response->viewData('applications')[1]['icon']);
        $this->assertSame($plain->launch_url, $response->viewData('applications')[1]['url']);
    }

    public function test_the_home_launcher_says_when_nothing_is_shared_yet(): void
    {
        config(['application-registry.default_application' => null]);
        DB::table('oauth_client_grants')->where('subject', (string) $this->user->id)->delete();

        $this->actingAs($this->user)->get('/')->assertOk()
            ->assertSee('No applications have been shared with you yet.')
            ->assertDontSee('data-launcher-app=', false);
    }

    public function test_the_launcher_reads_the_registry_even_while_the_apps_claim_uses_static_clients(): void
    {
        config(['application-registry.launch_enabled' => false, 'application-registry.default_application' => null]);
        $this->application->update(['name' => 'Registered Name', 'icon_url' => 'https://app.example.test/icon-192.png']);

        $this->assertSame('https://app.example.test/auth/redirect', app(RelyingApplications::class)->forSubject((string) $this->user->id)[0]['url']);
        $this->actingAs($this->user)->get('/')->assertOk()
            ->assertSee('href="https://app.example.test/auth/redirect" data-launcher-app="example-app"', false)
            ->assertSee('Registered Name')
            ->assertSee('src="https://app.example.test/icon-192.png"', false);
    }

    public function test_icons_stay_off_the_identity_responses_application_list(): void
    {
        $this->application->update(['icon_url' => 'https://app.example.test/icon-192.png']);
        $applications = app(RelyingApplications::class);

        $this->assertSame([['key' => 'example-app', 'name' => 'Example Application', 'url' => $this->application->launch_url]],
            $applications->forSubject((string) $this->user->id));
        $this->assertSame('https://app.example.test/icon-192.png',
            $applications->launcherForSubject((string) $this->user->id)[0]['icon']);
    }

    public function test_password_login_uses_the_home_policy_after_authentication(): void
    {
        config(['auth-manager.sign_in.code_after_password' => false]);
        $response = $this->post('/login', ['email' => $this->user->email, 'password' => 'synthetic-password'])
            ->assertRedirect(route('auth-manager.home'));
        $this->assertAuthenticatedAs($this->user);
        $this->get($response->headers->get('Location'))->assertRedirect($this->application->launch_url);
    }

    public function test_password_challenge_must_finish_before_default_launch(): void
    {
        config(['auth-manager.sign_in.code_after_password' => true]);
        $this->post('/login', ['email' => $this->user->email, 'password' => 'synthetic-password'])->assertRedirect('/login');
        $this->assertGuest();
        $this->get('/')->assertOk()->assertViewIs('welcome');
        $attempt = Mail::sent(TwoFactorLoginMail::class)->sole()->attempt;
        $response = $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $attempt->token, 'code' => $attempt->code])
            ->assertOk();
        $this->assertAuthenticatedAs($this->user);
        $this->get($response->json('redirect'))->assertRedirect($this->application->launch_url);
    }

    public function test_explicit_settings_and_oauth_destinations_take_precedence(): void
    {
        config(['auth-manager.sign_in.code_after_password' => false]);
        $oauth = url('/oauth/authorize').'?'.http_build_query(['client_id' => $this->client->id,
            'redirect_uri' => 'https://app.example.test/oauth/callback', 'state' => 'synthetic-state']);
        $this->withSession(['url.intended' => $oauth])
            ->post('/login', ['email' => $this->user->email, 'password' => 'synthetic-password'])->assertRedirect($oauth);
        $this->actingAs($this->user)->get('/settings')->assertOk()->assertViewIs('settings.account');
        $this->withSession(['url.intended' => url('/settings')]);
        $this->assertSame(url('/settings'), $this->user->getLoginRedirectUrl());
        $this->assertSame(route('auth-manager.home', absolute: false), $this->user->getLoginRedirectUrl());
    }

    private function registeredApplication(string $key, string $name, string $url, bool $grant = true): RegisteredApplication
    {
        $client = PassportClient::create(['id' => (string) Str::uuid(), 'name' => $name,
            'secret' => 'synthetic-secret', 'redirect_uris' => [$url.'/oauth/callback'],
            'grant_types' => ['authorization_code'], 'revoked' => false]);
        $application = RegisteredApplication::create(['key' => $key, 'name' => $name, 'launch_url' => $url, 'enabled' => true]);
        $application->clients()->attach($client);
        if ($grant) {
            app(OAuthClientGrantService::class)->grant((string) $this->user->id, (string) $client->id);
        }

        return $application;
    }
}
