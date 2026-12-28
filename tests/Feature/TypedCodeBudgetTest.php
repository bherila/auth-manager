<?php

namespace Tests\Feature;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\TypedCodeBudget;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use Illuminate\Testing\TestResponse;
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

        // The same answer a wrong code gets, down to the challenge ending on its fifth miss.
        foreach (range(2, 4) as $ignored) {
            $this->verify($attempt->token, $this->wrongCode($attempt))->assertUnprocessable()->assertExactJson(self::WRONG);
        }
        $this->verify($attempt->token, $attempt->code)->assertUnprocessable()
            ->assertJsonPath('message', 'Too many incorrect codes. Please sign in again for a new code.');
        $this->assertTrue($attempt->fresh()->is_used);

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
