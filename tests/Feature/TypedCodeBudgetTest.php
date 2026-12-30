<?php

namespace Tests\Feature;

use BWH\Auth\Events\PasskeyLoginSucceeded;
use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\PasskeyCredential;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\TypedCodeBudget;
use Illuminate\Cache\CacheManager;
use Illuminate\Cache\RateLimiter as CacheRateLimiter;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Testing\TestResponse;
use RuntimeException;
use Tests\TestCase;

/**
 * An account's allowance of wrong typed codes when the emailed code is its only factor: it is the
 * account's, it outlasts any one challenge, and using it up never keeps the owner out.
 */
final class TypedCodeBudgetTest extends TestCase
{
    use RefreshDatabase;

    private const PASSWORD = 'synthetic-password';

    private const WRONG = ['success' => false, 'message' => 'The verification code is incorrect. Please try again.'];

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Cache::flush();
        Mail::fake();
    }

    public function test_wrong_codes_count_across_challenges_and_a_correct_code_is_then_answered_as_wrong(): void
    {
        $user = $this->person();
        $this->spend($user, 10);

        $this->assertSame(0, AuthAuditLog::where('event', TypedCodeBudget::AUDIT_EVENT)->count());

        // A new challenge is still issued, and the right code for it gets the wrong-code answer.
        $attempt = $this->challenge($user);
        $this->verify($attempt->token, $attempt->code)->assertUnprocessable()->assertExactJson(self::WRONG);
        $this->assertGuest();
        $this->assertFalse($attempt->fresh()->is_used);

        $entry = AuthAuditLog::where('event', TypedCodeBudget::AUDIT_EVENT)->sole();
        $this->assertSame($user->id, (int) $entry->user_id);
        $this->assertFalse((bool) $entry->succeeded);
        $this->assertSame(['window' => 'hour', 'limit' => 10], $entry->metadata);
    }

    public function test_the_allowance_belongs_to_the_account_whatever_address_or_browser_guesses(): void
    {
        $user = $this->person();
        $other = $this->person();

        foreach (range(1, 10) as $i) {
            if ($i % 4 === 1) {
                $attempt = $this->challenge($user);
            }
            $this->flushSession();
            $this->withServerVariables(['REMOTE_ADDR' => '192.0.2.'.$i])
                ->verify($attempt->token, $this->wrongCode($attempt))->assertUnprocessable();
        }

        $attempt = $this->challenge($user);
        $this->withServerVariables(['REMOTE_ADDR' => '192.0.2.200'])
            ->verify($attempt->token, $attempt->code)->assertUnprocessable()->assertExactJson(self::WRONG);
        $this->assertGuest();

        // Someone else's account is untouched.
        $theirs = $this->challenge($other);
        $this->verify($theirs->token, $theirs->code)->assertOk();
        $this->assertAuthenticatedAs($other);
    }

    public function test_the_emailed_link_still_signs_in_and_gives_the_allowance_back(): void
    {
        $user = $this->person();
        $this->spend($user, 10);

        $attempt = $this->challenge($user);
        $this->verify($attempt->token, $attempt->code)->assertUnprocessable();

        $linked = TwoFactorAttempt::createForUser($user);
        $this->post("/api/auth/two-factor/confirm/{$linked->token}?secret=".urlencode((string) $linked->linkSecret()))->assertRedirect();
        $this->assertAuthenticatedAs($user);

        Auth::logout();
        $this->flushSession();
        $next = $this->challenge($user);
        $this->verify($next->token, $next->code)->assertOk();
        $this->assertAuthenticatedAs($user);
    }

    public function test_the_allowance_returns_when_its_hour_and_its_day_have_passed(): void
    {
        $user = $this->person();
        $this->spend($user, 10);
        $this->travel(61)->minutes();

        $attempt = $this->challenge($user);
        $this->verify($attempt->token, $this->wrongCode($attempt))->assertUnprocessable();
        $this->verify($attempt->token, $attempt->code)->assertOk();
        $this->assertAuthenticatedAs($user);
        Auth::logout();
        $this->flushSession();

        // Thirty in a day, however they are spread over its hours.
        foreach (range(1, 3) as $ignored) {
            $this->spend($user, 10);
            $this->travel(61)->minutes();
        }
        $attempt = $this->challenge($user);
        $this->verify($attempt->token, $attempt->code)->assertUnprocessable()->assertExactJson(self::WRONG);
        $this->assertSame(['window' => 'day', 'limit' => 30], AuthAuditLog::where('event', TypedCodeBudget::AUDIT_EVENT)->sole()->metadata);

        $this->travel(24)->hours();
        $attempt = $this->challenge($user);
        $this->verify($attempt->token, $attempt->code)->assertOk();
        $this->assertAuthenticatedAs($user);
    }

    public function test_a_code_that_follows_a_password_is_not_held_to_the_code_only_allowance(): void
    {
        config(['auth-manager.sign_in.code_after_password' => true]);
        $user = $this->person();
        $this->spend($user, 10);

        $this->post('/login', ['email' => $user->email, 'password' => self::PASSWORD])->assertRedirect('/login');
        $attempt = TwoFactorAttempt::query()->latest('id')->firstOrFail();
        $this->verify($attempt->token, $attempt->code)->assertOk();
        $this->assertAuthenticatedAs($user);
    }

    public function test_a_code_turned_away_costs_the_challenge_nothing_so_its_emailed_link_still_signs_in(): void
    {
        $user = $this->person();
        $this->spend($user, 10);
        $failures = AuthAuditLog::where('event', AuthAuditLog::EVENT_TWO_FACTOR_FAILED)->count();

        // More typed codes, right and wrong, than one challenge survives.
        $attempt = TwoFactorAttempt::createForUser($user);
        $cap = (int) config('bherila-auth.two_factor.max_wrong_codes', 5);
        foreach (range(1, $cap + 3) as $i) {
            $this->verify($attempt->token, $i % 2 === 0 ? $attempt->code : $this->wrongCode($attempt))
                ->assertUnprocessable()->assertExactJson(self::WRONG);
        }
        $this->assertGuest();
        $this->assertFalse($attempt->fresh()->is_used);

        // Each is recorded as the wrong code it was answered as, and the pause itself once.
        $this->assertSame($failures + $cap + 3, AuthAuditLog::where('event', AuthAuditLog::EVENT_TWO_FACTOR_FAILED)->count());
        $this->assertSame(1, AuthAuditLog::where('event', TypedCodeBudget::AUDIT_EVENT)->count());

        $this->post("/api/auth/two-factor/confirm/{$attempt->token}?secret=".urlencode((string) $attempt->linkSecret()))->assertRedirect();
        $this->assertAuthenticatedAs($user);
    }

    public function test_a_code_turned_away_is_answered_exactly_as_a_wrong_code_is(): void
    {
        $limited = $this->person();
        $this->spend($limited, 10);
        $other = $this->person();

        $refused = $this->challenge($limited);
        $wrong = $this->challenge($other);

        $json = [$this->verify($refused->token, $refused->code), $this->verify($wrong->token, $this->wrongCode($wrong))];
        $this->assertSame($json[1]->getStatusCode(), $json[0]->getStatusCode());
        $this->assertSame($json[1]->json(), $json[0]->json());

        // The sign-in page's own form post, which answers with a redirect.
        $form = [];
        foreach ([[$refused, $refused->code], [$wrong, $this->wrongCode($wrong)]] as [$attempt, $code]) {
            $this->flushSession();
            $response = $this->post('/api/auth/two-factor/verify', ['attempt_token' => $attempt->token, 'code' => $code]);
            $form[] = [$response->getStatusCode(), $response->headers->get('Location'), json_encode(session('errors'))];
        }
        $this->assertSame($form[1], $form[0]);
        $this->assertSame(302, $form[0][0]);
        $this->assertStringContainsString('The verification code is incorrect. Please try again.', (string) $form[0][2]);
        $this->assertGuest();
    }

    public function test_a_value_the_code_field_rejects_for_its_shape_takes_nothing_from_the_allowance(): void
    {
        // Fewer than the values sent below.
        config(['auth-manager.sign_in.code_only_wrong_codes.hour' => 3]);
        $user = $this->person();
        $attempt = $this->challenge($user);

        foreach (['12345', '1234567', '', ['000000'], 123456, null, str_repeat('é', 5), str_repeat('é', 7)] as $value) {
            $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $attempt->token, 'code' => $value])
                ->assertUnprocessable()->assertJsonValidationErrors('code');
        }
        $this->assertFalse($attempt->fresh()->is_used);
        $this->verify($attempt->token, $attempt->code)->assertOk();
        $this->assertAuthenticatedAs($user);
    }

    public function test_six_characters_of_any_kind_are_a_guess_and_count(): void
    {
        $user = $this->person();
        $attempt = null;
        foreach (range(1, 10) as $i) {
            if ($attempt === null || $attempt->fresh()->is_used) {
                $attempt = $this->challenge($user);
            }
            // Six characters, more than six bytes.
            $this->verify($attempt->token, $i % 2 === 0 ? 'éééééé' : 'ab cd!')->assertUnprocessable()->assertExactJson(
                $attempt->fresh()->is_used ? ['success' => false, 'message' => 'Too many incorrect codes. Please sign in again for a new code.'] : self::WRONG,
            );
        }

        $attempt = $this->challenge($user);
        $this->verify($attempt->token, $attempt->code)->assertUnprocessable()->assertExactJson(self::WRONG);
        $this->assertGuest();
    }

    public function test_a_cache_failure_while_giving_the_allowance_back_does_not_interrupt_the_sign_in(): void
    {
        Exceptions::fake();
        $user = $this->person();
        $this->spend($user, 3);
        $attempt = $this->challenge($user);

        // The application's own limiter, failing only where the allowance is given back.
        $limiter = new class(Cache::store()) extends CacheRateLimiter
        {
            public function adopt(CacheRateLimiter $limiter): static
            {
                $this->cache = $limiter->cache;
                $this->limiters = $limiter->limiters;

                return $this;
            }

            public function clear($key)
            {
                if (str_starts_with((string) $key, 'auth-manager:typed-code-budget:')) {
                    throw new RuntimeException('synthetic cache failure');
                }

                parent::clear($key);
            }
        };
        RateLimiter::swap($limiter->adopt(app(CacheRateLimiter::class)));

        $this->verify($attempt->token, $attempt->code)->assertOk();
        $this->assertAuthenticatedAs($user);
        // The evidence of the sign-in was recorded before the allowance was touched.
        $this->assertNotNull(session(AuthenticationContext::SESSION_KEY));
        Exceptions::assertReported(fn (RuntimeException $exception): bool => $exception->getMessage() === 'synthetic cache failure');

        // The passkey listener ends the same way.
        Exceptions::fake();
        event(new PasskeyLoginSucceeded($user, new PasskeyCredential, false));
        Exceptions::assertReported(RuntimeException::class);
    }

    public function test_a_cache_failure_while_remembering_a_password_challenge_does_not_interrupt_issuance(): void
    {
        Exceptions::fake();
        config(['auth-manager.sign_in.code_after_password' => true]);
        $user = $this->person();

        // The application's own cache, failing only where the challenge is remembered.
        $cache = new class(app()) extends CacheManager
        {
            public function adopt(CacheManager $cache): static
            {
                $this->stores = $cache->stores;
                $this->customCreators = $cache->customCreators;

                return $this;
            }

            public function put(mixed $key, mixed $value, mixed $ttl = null): bool
            {
                if (is_string($key) && str_starts_with($key, 'auth-manager:challenge-follows-password:')) {
                    throw new RuntimeException('synthetic cache failure');
                }

                return $this->store()->put($key, $value, $ttl);
            }
        };
        Cache::swap($cache->adopt(app('cache')));

        $this->post('/login', ['email' => $user->email, 'password' => self::PASSWORD])->assertRedirect('/login');
        $attempt = TwoFactorAttempt::query()->latest('id')->firstOrFail();
        $this->assertTrue($attempt->isValid());
        Exceptions::assertReported(fn (RuntimeException $exception): bool => $exception->getMessage() === 'synthetic cache failure');

        // Unremembered, the challenge is held to the allowance like a code-only one, and still works.
        $this->assertTrue(app(TypedCodeBudget::class)->isCodeOnly($attempt));
        $this->verify($attempt->token, $attempt->code)->assertOk();
        $this->assertAuthenticatedAs($user);
    }

    /** Use up `$count` typed codes for the account, over as many code-only challenges as that takes. */
    private function spend(User $user, int $count): void
    {
        $attempt = null;
        foreach (range(1, $count) as $i) {
            if ($attempt === null || $attempt->fresh()->is_used) {
                $attempt = $this->challenge($user);
            }
            $this->verify($attempt->token, $this->wrongCode($attempt))->assertUnprocessable();
        }
    }

    /** A code-only challenge, asked for the way the sign-in page asks. */
    private function challenge(User $user): TwoFactorAttempt
    {
        // Issuing has a budget of its own, per address and per network address.
        $this->travel(2)->minutes();
        $token = $this->postJson('/login/email-code', ['email' => $user->email])->assertOk()->json('attempt_token');

        return TwoFactorAttempt::where('token', TwoFactorAttempt::tokenIndex($token))->firstOrFail();
    }

    private function wrongCode(TwoFactorAttempt $attempt): string
    {
        return $attempt->code === '000000' ? '000001' : '000000';
    }

    private function person(): User
    {
        return User::factory()->create(['user_role' => 'user', 'password' => Hash::make(self::PASSWORD), 'remember_token' => null]);
    }

    private function verify(string $token, string $code): TestResponse
    {
        return $this->postJson('/api/auth/two-factor/verify', ['attempt_token' => $token, 'code' => $code]);
    }
}
