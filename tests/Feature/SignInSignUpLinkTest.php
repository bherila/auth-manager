<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Mail;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository;
use Tests\TestCase;

/**
 * The sign-in page links to the provider's sign-up page (docs/application-registration.md,
 * "Sign-up page"), so someone without an account who lands on sign-in can find it. A link is
 * offered exactly when that sign-up page answers, and only for the application being signed in to.
 */
final class SignInSignUpLinkTest extends TestCase
{
    use RefreshDatabase;

    private const PASSWORD = 'synthetic-password-1';

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Mail::fake();
        config(['mail.default' => 'smtp', 'auth-manager.sign_in.code_after_password' => false]);
    }

    public function test_a_direct_visit_links_to_the_sign_up_page_of_the_application_that_takes_sign_ups(): void
    {
        $this->signUpsFor(['synthetic-app']);
        $this->application('synthetic-app', 'Synthetic Application', everyone: true);

        $this->get('/login')->assertOk()
            ->assertSee('id="sign-up-links"', false)
            ->assertSee('New to Synthetic Application?')
            ->assertSee('href="'.url('/sign-up/synthetic-app').'"', false);
        $this->get('/sign-up/synthetic-app')->assertOk();
    }

    public function test_no_link_while_sign_up_is_off_or_closed(): void
    {
        // Registered and Everyone-allowed, but the operator has not opened sign-up.
        [$application] = $this->application('synthetic-app', 'Synthetic Application', everyone: true);
        $this->get('/login')->assertOk()->assertDontSee('id="sign-up-links"', false);

        // Opened, but the access list no longer allows Everyone: the sign-up page answers 404, so no link.
        $this->signUpsFor(['synthetic-app']);
        app(ApplicationAccessLists::class)->remove($application, ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_EVERYONE));
        $this->get('/sign-up/synthetic-app')->assertNotFound();
        $this->get('/login')->assertOk()->assertDontSee('id="sign-up-links"', false);

        // Opened and Everyone-allowed again: the link is back.
        $this->allowEveryone($application);
        $this->get('/login')->assertOk()->assertSee('id="sign-up-links"', false);

        // Opened, but the application is disabled.
        $application->update(['enabled' => false]);
        $this->get('/login')->assertOk()->assertDontSee('id="sign-up-links"', false);
    }

    public function test_a_direct_visit_offers_every_application_that_takes_sign_ups_by_name(): void
    {
        $this->signUpsFor(['zeta-app', 'alpha-app']);
        $this->application('zeta-app', 'Zeta Application', everyone: true);
        $this->application('alpha-app', 'Alpha Application', everyone: true);
        $this->application('closed-app', 'Closed Application', everyone: true);

        $this->get('/login')->assertOk()
            ->assertSeeInOrder(['Create one for', 'Alpha Application', 'Zeta Application'])
            ->assertSee('href="'.url('/sign-up/alpha-app').'"', false)
            ->assertSee('href="'.url('/sign-up/zeta-app').'"', false)
            ->assertDontSee('Closed Application');
    }

    public function test_a_sign_in_for_an_application_offers_only_that_application(): void
    {
        $this->signUpsFor(['synthetic-app', 'other-app']);
        [, $client] = $this->application('synthetic-app', 'Synthetic Application', everyone: true);
        $this->application('other-app', 'Other Application', everyone: true);

        $this->get('/oauth/authorize?'.$this->authorization($client))->assertRedirect('/login');

        $this->get('/login')->assertOk()
            ->assertSee('New to Synthetic Application?')
            ->assertSee('href="'.url('/sign-up/synthetic-app').'"', false)
            ->assertDontSee('Other Application');
    }

    public function test_a_sign_in_for_an_application_without_sign_up_offers_none(): void
    {
        $this->signUpsFor(['other-app']);
        [, $client] = $this->application('synthetic-app', 'Synthetic Application', everyone: true);
        $this->application('other-app', 'Other Application', everyone: true);

        $this->get('/oauth/authorize?'.$this->authorization($client))->assertRedirect('/login');

        $this->get('/login')->assertOk()->assertDontSee('id="sign-up-links"', false);
    }

    public function test_a_sign_in_for_anything_else_offers_none(): void
    {
        $this->signUpsFor(['synthetic-app']);
        $this->application('synthetic-app', 'Synthetic Application', everyone: true);

        // An unregistered client's authorization request.
        $unregistered = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Unregistered Client', ['https://other.example.test/callback']);
        $this->get('/oauth/authorize?'.$this->authorization($unregistered, 'https://other.example.test/callback'))->assertRedirect('/login');
        $this->get('/login')->assertOk()->assertDontSee('id="sign-up-links"', false);

        // The provider's own settings.
        session()->put('url.intended', url('/settings'));
        $this->get('/login')->assertOk()->assertDontSee('id="sign-up-links"', false);
    }

    public function test_no_link_while_finishing_a_passwords_emailed_code(): void
    {
        $this->signUpsFor(['synthetic-app']);
        $this->application('synthetic-app', 'Synthetic Application', everyone: true);
        config(['auth-manager.sign_in.code_after_password' => true]);
        $user = User::factory()->create(['email' => 'person@example.test', 'password' => self::PASSWORD, 'user_role' => 'user']);

        $this->from('/login')->post('/login', ['email' => $user->email, 'password' => self::PASSWORD]);

        $this->get('/login')->assertOk()
            ->assertSee('data-attempt-token', false)
            ->assertDontSee('id="sign-up-links"', false);
    }

    /** @param list<string> $keys */
    private function signUpsFor(array $keys): void
    {
        config(['auth-manager.application_registration.applications' => $keys]);
    }

    /** @return array{RegisteredApplication, Client} */
    private function application(string $key, string $name, bool $everyone = false): array
    {
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient($name, ["https://{$key}.example.test/callback"]);
        $application = RegisteredApplication::query()->create(['key' => $key, 'name' => $name, 'launch_url' => "https://{$key}.example.test", 'enabled' => true]);
        $application->clients()->attach($client->getKey());
        if ($everyone) {
            $this->allowEveryone($application);
        }

        return [$application->fresh(), $client];
    }

    private function allowEveryone(RegisteredApplication $application): void
    {
        $lists = app(ApplicationAccessLists::class);
        $lists->put($application, ApplicationAccessEntry::PRINCIPAL_EVERYONE, ApplicationAccessEntry::EFFECT_ALLOW, ApplicationAccessEntry::SOURCE_ADMINISTRATOR);
        $lists->reconcileApplication($application);
    }

    private function authorization(Client $client, ?string $callback = null): string
    {
        return http_build_query([
            'client_id' => (string) $client->getKey(),
            'redirect_uri' => $callback ?? $client->redirect_uris[0],
            'response_type' => 'code',
            'scope' => 'identity:read',
            'state' => 'state-value',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', str_repeat('v', 64), true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
        ]);
    }
}
