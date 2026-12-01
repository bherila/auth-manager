<?php

namespace Tests\Feature;

use BWH\AuthManager\Http\Controllers\OAuthUserController;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\RecoveryHighWater;
use BWH\AuthManager\Support\RelyingApplications;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Laravel\Passport\AccessToken;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Launch destinations are explicit instance registrations. OAuth callback metadata never
 * guesses an application's sign-in route, including while identity keys use legacy labels.
 */
class RelyingApplicationsTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();

        User::factory()->create(['id' => 1]);
    }

    private function client(string $name, string $redirectUris, bool $revoked = false): string
    {
        $clientId = (string) Str::uuid();

        DB::table('oauth_clients')->insert([
            'id' => $clientId,
            'name' => $name,
            'secret' => 'secret',
            'redirect_uris' => $redirectUris,
            'grant_types' => json_encode(['authorization_code']),
            'revoked' => $revoked,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        return $clientId;
    }

    private function grant(string $clientId, string $subject = '1'): void
    {
        DB::table('oauth_client_grants')->insert([
            'oauth_client_id' => $clientId,
            'subject' => $subject,
            'created_at' => now(),
            'updated_at' => now(),
        ]);
    }

    private function register(string $clientId, string $launchUrl): RegisteredApplication
    {
        $application = RegisteredApplication::create([
            'key' => 'example-'.str_replace('-', '', $clientId), 'name' => 'Example Application',
            'launch_url' => $launchUrl, 'enabled' => true,
        ]);
        $application->clients()->attach($clientId);

        return $application;
    }

    #[DataProvider('explicitLaunchPaths')]
    public function test_legacy_links_use_the_registered_destination_without_inventing_a_sign_in_path(string $path): void
    {
        config(['application-registry.launch_enabled' => false]);
        $clientId = $this->client('Example Application', json_encode(['https://app.example.test/oauth/callback']));
        $this->grant($clientId);
        $this->register($clientId, 'https://app.example.test'.$path);

        $this->assertSame([
            ['key' => 'example-application', 'name' => 'Example Application', 'url' => 'https://app.example.test'.$path],
        ], (new RelyingApplications)->forSubject('1'));
    }

    public static function explicitLaunchPaths(): array
    {
        return [['/auth/redirect'], ['/oauth/redirect'], ['/login'], ['/custom/connect/start']];
    }

    public function test_an_unregistered_client_does_not_invent_a_homepage_launch_link(): void
    {
        $this->grant($this->client('Example Application', json_encode(['https://app.example.test/oauth/callback'])));

        $this->assertSame([], (new RelyingApplications)->forSubject('1'));
        $this->assertDatabaseCount('registered_applications', 0);
    }

    public function test_a_disabled_registration_cannot_fall_back_to_the_clients_homepage(): void
    {
        $clientId = $this->client('Example Application', json_encode(['https://app.example.test/oauth/callback']));
        $this->grant($clientId);
        $this->register($clientId, 'https://app.example.test/custom/connect/start')->update(['enabled' => false]);

        $this->assertSame([], (new RelyingApplications)->forSubject('1'));
    }

    public function test_each_registered_client_uses_its_explicit_sign_in_destination(): void
    {
        $clientId = $this->client('Finance', json_encode(['https://pf.example.test/oauth/callback']));
        $this->register($clientId, 'https://pf.example.test/sign-in/start');
        $this->grant($clientId);

        $this->assertSame(
            [['key' => 'finance', 'name' => 'Finance', 'url' => 'https://pf.example.test/sign-in/start']],
            (new RelyingApplications)->forSubject('1'),
        );
    }

    public function test_a_client_without_a_subject_grant_is_not_an_application(): void
    {
        $clientId = $this->client('Finance', json_encode(['https://pf.example.test/oauth/callback']));
        $this->register($clientId, 'https://pf.example.test/sign-in/start');

        $this->assertSame([], (new RelyingApplications)->forSubject('1'));
    }

    public function test_a_grant_only_claims_token_eligibility_for_the_provider_subject(): void
    {
        $user = User::factory()->create();
        $clientId = $this->client('Finance', json_encode(['https://pf.example.test/oauth/callback']));
        $this->register($clientId, 'https://pf.example.test/sign-in/start');
        $this->grant($clientId, (string) $user->getKey());

        $this->assertSame(
            [['key' => 'finance', 'name' => 'Finance', 'url' => 'https://pf.example.test/sign-in/start']],
            (new RelyingApplications)->forSubject((string) $user->getKey()),
        );
        $this->assertDatabaseHas('oauth_client_grants', [
            'oauth_client_id' => $clientId,
            'subject' => $user->getKey(),
        ]);
    }

    public function test_a_revoked_client_is_not_an_application(): void
    {
        $clientId = $this->client('Retired', json_encode(['https://retired.example.test/oauth/callback']), revoked: true);
        $this->grant($clientId);
        $this->register($clientId, 'https://retired.example.test/start');

        $this->assertSame([], (new RelyingApplications)->forSubject('1'));
    }

    /** Unregistered clients never supply navigation destinations, regardless of callback metadata. */
    public function test_unregistered_clients_cannot_derive_a_launch_destination_from_malformed_callbacks(): void
    {
        $this->grant($this->client('Machine', json_encode([])));
        $this->grant($this->client('Relative', json_encode(['/callback'])));
        $this->grant($this->client('Malformed', 'not json'));

        $this->assertSame([], (new RelyingApplications)->forSubject('1'));
    }

    /**
     * The list rides on the identity payload so a relying application can cache it in the
     * session it is already opening, instead of calling back here to render every page.
     */
    public function test_the_identity_payload_carries_the_application_list(): void
    {
        $user = User::factory()->create();
        $clientId = $this->client('Finance', json_encode(['https://pf.example.test/oauth/callback']));
        $this->register($clientId, 'https://pf.example.test/sign-in/start');
        $this->grant($clientId, (string) $user->getKey());
        DB::table('oauth_access_tokens')->insert([
            'id' => 'synthetic-identity-token', 'user_id' => $user->id, 'client_id' => $clientId,
            'scopes' => '[]', 'revoked' => false, 'credential_version' => 0,
        ]);
        $user->withAccessToken(new AccessToken(['oauth_access_token_id' => 'synthetic-identity-token', 'oauth_client_id' => $clientId, 'oauth_user_id' => (string) $user->id]));
        $request = Request::create('/api/oauth/user');
        $request->setUserResolver(fn (): User => $user);

        // Invoked directly rather than over HTTP: the route is guarded by `auth:api`, and
        // standing up Passport's signing keys would test its crypto rather than this payload.
        $payload = (new OAuthUserController(new RelyingApplications, app(RecoveryHighWater::class)))($request)->getData(true);

        $this->assertSame((string) $user->getKey(), $payload['sub']);
        $this->assertSame(
            [['key' => 'finance', 'name' => 'Finance', 'url' => 'https://pf.example.test/sign-in/start']],
            $payload['apps'],
        );
    }

    public function test_a_non_default_port_is_kept(): void
    {
        $clientId = $this->client('Local', json_encode(['https://app.example.test:8443/oauth/callback']));
        $this->register($clientId, 'https://app.example.test:8443/start');
        $this->grant($clientId);

        $this->assertSame('https://app.example.test:8443/start', (new RelyingApplications)->forSubject('1')[0]['url']);
    }
}
