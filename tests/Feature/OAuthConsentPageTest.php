<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Scope;
use Tests\TestCase;

/**
 * The provider's own consent page says what the application asked for and where the browser
 * goes next, and says so plainly when nobody vouches for the application's name.
 */
final class OAuthConsentPageTest extends TestCase
{
    use RefreshDatabase;

    private const CALLBACK = 'https://app.example.test/oauth/callback';

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $this->assertNotFalse($key);
        $this->assertTrue(openssl_pkey_export($key, $private));
        config(['passport.private_key' => $private, 'passport.public_key' => openssl_pkey_get_details($key)['key']]);
    }

    public function test_a_sign_in_request_shows_the_identity_sentence_and_the_host_it_returns_to(): void
    {
        $client = $this->client('Example Application');
        $person = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $person->getKey(), (string) $client->getKey());

        $this->actingAs($person)->get('/oauth/authorize?'.http_build_query([
            'client_id' => $client->getKey(), 'redirect_uri' => self::CALLBACK, 'response_type' => 'code', 'scope' => 'identity:read',
            'state' => 'state-value', 'prompt' => 'consent', 'code_challenge' => str_repeat('a', 43), 'code_challenge_method' => 'S256',
        ]))->assertOk()
            ->assertSee('Authorize Example Application')
            ->assertSee('This application is requesting access to your account identity.')
            ->assertSee('After you continue, your browser returns to:')
            ->assertSee('<bdi>app.example.test</bdi>', false)
            ->assertDontSee('Unverified application')
            ->assertDontSee('registered itself automatically');
    }

    public function test_more_than_identity_is_listed_by_description_and_never_summed_up_as_identity(): void
    {
        $page = $this->page($this->client('Example Application'), [
            new Scope('identity:read', 'Read your account identity'),
            new Scope('mcp:use', 'Use the protected MCP service'),
            new Scope('offers:read', 'Read protected offer data'),
        ]);

        foreach (['Read your account identity', 'Use the protected MCP service', 'Read protected offer data'] as $description) {
            $this->assertStringContainsString('<li class="wrap-anywhere">'.$description.'</li>', $page);
        }
        $this->assertStringContainsString('This application will be able to', $page);
        $this->assertStringNotContainsString('requesting access to your account identity', $page);

        // One scope that is not identity is still not identity.
        $single = $this->page($this->client('Other Application'), [new Scope('offers:read', 'Read protected offer data')]);
        $this->assertStringContainsString('Read protected offer data', $single);
        $this->assertStringNotContainsString('requesting access to your account identity', $single);
    }

    public function test_a_client_that_registered_itself_is_marked_unverified_with_the_host_it_returns_to(): void
    {
        $client = $this->client('Example Application', ['https://callback.other.example.test:8443/cb']);
        $client->forceFill(['dynamically_registered_at' => now()])->save();

        $page = $this->page($client->fresh(), [new Scope('mcp:use', 'Use the protected MCP service')], 'https://callback.other.example.test:8443/cb');

        $this->assertStringContainsString('Unverified application', $page);
        $this->assertStringContainsString('This client registered itself automatically and chose its own name. Allow access only if you recognize where it sends you back:', $page);
        $this->assertStringContainsString('<bdi>callback.other.example.test:8443</bdi>', $page);
        $this->assertStringContainsString('Use the protected MCP service', $page);
        $this->assertStringNotContainsString('After you continue, your browser returns to:', $page);
    }

    public function test_the_host_shown_is_the_one_a_browser_goes_to(): void
    {
        foreach ([
            'https://APP.Example.Test:443/cb?x=1' => 'app.example.test',
            'http://127.0.0.1:39053/callback' => 'http://127.0.0.1:39053',
            'https://app.example.test\\@other.example.test/cb' => 'app.example.test',
            'com.example.app:/oauth/callback' => 'com.example.app:/oauth/callback',
        ] as $redirect => $shown) {
            $page = $this->page($this->client('Example Application', [$redirect]), [new Scope('identity:read', 'Read your account identity')], $redirect);
            $this->assertStringContainsString('<bdi>'.e($shown).'</bdi>', $page, $redirect);
        }
    }

    /** @param  list<string>  $redirects */
    private function client(string $name, array $redirects = [self::CALLBACK]): PassportClient
    {
        $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient($name, $redirects);

        return PassportClient::query()->findOrFail($client->getKey());
    }

    /**
     * The consent view as Passport renders it, for an authorization request with these scopes.
     *
     * @param  list<Scope>  $scopes
     */
    private function page(PassportClient $client, array $scopes, ?string $redirect = null): string
    {
        $request = Request::create('/oauth/authorize', 'GET', ['client_id' => $client->getKey(), 'redirect_uri' => $redirect ?? self::CALLBACK, 'state' => 'state-value']);
        $this->app->instance('request', $request);

        return view('oauth.authorize', [
            'client' => $client, 'user' => User::factory()->make(), 'scopes' => $scopes, 'request' => $request, 'authToken' => 'synthetic-token',
        ])->render();
    }
}
