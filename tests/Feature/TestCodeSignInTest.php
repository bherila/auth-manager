<?php

namespace Tests\Feature;

use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\TestCodeEnvironments;
use Carbon\CarbonInterface;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Response;
use Tests\TestCase;

/**
 * The shared library's fixed sign-in code is a credential every visitor knows. It may be
 * accepted only for a flagged test login, in a listed environment, with the setting on.
 */
final class TestCodeSignInTest extends TestCase
{
    use RefreshDatabase;

    private const TEST_CODE = '999999';

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Cache::flush();
        Mail::fake();
        config(['app.key' => 'base64:'.base64_encode(str_repeat('k', 32)), 'auth-manager.sign_in.code_only' => true]);
    }

    public function test_the_published_default_lists_only_local_and_testing_and_leaves_the_code_off(): void
    {
        $this->assertSame(['local', 'testing'], config('bherila-auth.two_factor.test_code_environments'));
        $this->assertFalse((bool) config('bherila-auth.two_factor.allow_test_code'));
    }

    /** @return array<string, array{mixed, list<string>}> */
    public static function environmentSettings(): array
    {
        return [
            'unset' => [null, ['local', 'testing']],
            'blank' => ['', ['local', 'testing']],
            'separators only' => [' , ,', ['local', 'testing']],
            'not a string' => [true, ['local', 'testing']],
            'one name' => ['staging', ['staging']],
            'trimmed, lowercased, de-duplicated' => [' Local, STAGING ,staging', ['local', 'staging']],
            'production is dropped' => ['staging,production', ['staging']],
            'production alone falls back' => ['Production', ['local', 'testing']],
            'a wildcard is dropped' => ['*', ['local', 'testing']],
            'a pattern that could match production is dropped' => ['staging,prod*', ['staging']],
        ];
    }

    /** @param list<string> $expected */
    #[DataProvider('environmentSettings')]
    public function test_the_environment_setting_never_yields_an_empty_list_or_production(mixed $setting, array $expected): void
    {
        $this->assertSame($expected, TestCodeEnvironments::parse($setting));
    }

    public function test_a_flagged_test_login_signs_in_with_the_test_code_in_a_listed_environment(): void
    {
        $user = $this->syntheticUser();
        $this->enableTestCode('staging', 'staging');

        $this->submitTestCode($user)->assertOk();
        $this->assertAuthenticatedAs($user);
    }

    public function test_the_test_code_earns_no_passkey_enrollment_proof_and_no_address_proof(): void
    {
        $user = $this->syntheticUser();
        $this->enableTestCode('staging', 'staging');

        $this->submitTestCode($user)->assertOk();
        $this->assertAuthenticatedAs($user);
        $this->assertFalse(session()->has(RequireRecentPasskeyAuthentication::SESSION_KEY));
        $this->assertFalse(RequireRecentPasskeyAuthentication::hasRecentLocalAuthentication(request()));
        $this->assertNull($user->fresh()->email_proven_at);
        $this->withHeader('X-CSRF-TOKEN', csrf_token())->postJson('/api/passkeys/register/options')->assertForbidden();
    }

    public function test_an_ordinary_identity_never_signs_in_with_the_test_code(): void
    {
        $user = User::factory()->create(['email' => 'ordinary@example.test']);
        $this->enableTestCode('staging', 'staging');

        $this->assertFalse($user->is_test);
        $this->submitTestCode($user)->assertStatus(422);
        $this->assertGuest();
    }

    public function test_the_test_code_is_refused_while_the_setting_is_off(): void
    {
        $user = $this->syntheticUser();
        $this->enableTestCode('staging', 'staging');
        config(['bherila-auth.two_factor.allow_test_code' => false]);

        $this->submitTestCode($user)->assertStatus(422);
        $this->assertGuest();
    }

    public function test_the_test_code_is_refused_in_an_environment_the_setting_does_not_list(): void
    {
        $user = $this->syntheticUser();
        $this->enableTestCode('staging', null);

        $this->submitTestCode($user)->assertStatus(422);
        $this->assertGuest();
    }

    public function test_the_test_code_is_refused_in_production_even_when_the_setting_names_it(): void
    {
        $user = $this->syntheticUser();
        $this->enableTestCode('production', 'production,staging');

        $this->submitTestCode($user)->assertStatus(422);
        $this->assertGuest();
    }

    public function test_an_expired_test_login_cannot_use_the_test_code(): void
    {
        $user = $this->syntheticUser(now()->addMinutes(5));
        $this->enableTestCode('staging', 'staging');
        $token = $this->requestCode($user);
        $this->travelTo(now()->addMinutes(6));
        $this->assertLessThan(config('bherila-auth.two_factor.expires_minutes'), 6);

        $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $token, 'code' => self::TEST_CODE])->assertStatus(422);
        $this->assertGuest();
    }

    /**
     * Outside the `testing` environment the framework enforces request-forgery protection,
     * so these requests carry a session token as a browser would.
     */
    private function enableTestCode(string $runningEnvironment, ?string $setting): void
    {
        $this->app['env'] = $runningEnvironment;
        $this->withSession(['_token' => 'synthetic-token'])->withHeader('X-CSRF-TOKEN', 'synthetic-token');
        config([
            'bherila-auth.two_factor.allow_test_code' => true,
            'bherila-auth.two_factor.test_code_environments' => TestCodeEnvironments::parse($setting),
        ]);
    }

    private function requestCode(User $user): string
    {
        return (string) $this->postJson('/login/email-code', ['email' => $user->email])->assertOk()->json('attempt_token');
    }

    /** @return TestResponse<Response> */
    private function submitTestCode(User $user): TestResponse
    {
        return $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $this->requestCode($user), 'code' => self::TEST_CODE]);
    }

    private function syntheticUser(?CarbonInterface $expiresAt = null): User
    {
        $user = User::factory()->make(['email' => 'synthetic-'.Str::lower(Str::random(8)).'@example.test']);
        $user->forceFill(['is_test_login' => true, 'test_login_expires_at' => $expiresAt ?? now()->addHour()])->save();

        return $user;
    }
}
