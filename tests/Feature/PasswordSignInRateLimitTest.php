<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\ViewErrorBag;
use Illuminate\Testing\TestResponse;
use Tests\TestCase;

/** The `auth-manager.password-login` limiter, on top of the lockout per address and IP. */
final class PasswordSignInRateLimitTest extends TestCase
{
    use RefreshDatabase;

    private const PASSWORD = 'synthetic-password';

    public function test_one_ip_may_submit_twenty_passwords_a_minute(): void
    {
        for ($i = 0; $i < 20; $i++) {
            $this->assertChecked($this->signIn("person{$i}@example.test", 'wrong', '192.0.2.1'));
        }

        $refused = $this->signIn('another@example.test', 'wrong', '192.0.2.1')
            ->assertRedirect('/login')
            ->assertHeader('Retry-After')
            ->assertSessionHasInput('email', 'another@example.test')
            ->assertSessionMissing('_old_input.password');
        $this->assertRefused($refused);

        $this->assertChecked($this->signIn('another@example.test', 'wrong', '192.0.2.2'));
    }

    public function test_one_address_takes_thirty_wrong_passwords_in_five_minutes_from_everywhere(): void
    {
        $person = $this->person();
        foreach (range(1, 6) as $host) {
            for ($i = 0; $i < 5; $i++) {
                $this->assertChecked($this->signIn($i % 2 === 0 ? strtoupper($person->email) : $person->email, 'wrong', '192.0.2.'.$host));
            }
        }

        $this->assertRefused($this->signIn($person->email, self::PASSWORD, '198.51.100.7'));
        $this->assertGuest();
        // Another address is not affected.
        $this->assertChecked($this->signIn('someone@example.test', 'wrong', '198.51.100.7'));

        $this->travel(301)->seconds();
        $this->signIn($person->email, self::PASSWORD, '198.51.100.7');
        $this->assertAuthenticatedAs($person);
    }

    public function test_one_ip_cannot_use_up_an_addresss_budget(): void
    {
        $person = $this->person();
        // Five are checked; the lockout refuses the rest, which count for nothing here.
        foreach (range(1, 3) as $minute) {
            for ($i = 0; $i < 15; $i++) {
                $this->signIn($person->email, 'wrong', '192.0.2.1');
            }
            $this->travel(61)->seconds();
        }
        $this->assertRefused($this->signIn($person->email, 'wrong', '192.0.2.1'));

        $this->signIn($person->email, self::PASSWORD, '198.51.100.7');
        $this->assertAuthenticatedAs($person);
    }

    private function person(): User
    {
        return User::factory()->create(['email' => 'person@example.test', 'user_role' => 'user', 'password' => Hash::make(self::PASSWORD)]);
    }

    private function signIn(string $email, string $password, string $ip): TestResponse
    {
        return $this->from('/login')->withServerVariables(['REMOTE_ADDR' => $ip])
            ->post('/login', ['email' => $email, 'password' => $password]);
    }

    private function assertRefused(TestResponse $response): void
    {
        $response->assertSessionHas('errors', static fn (ViewErrorBag $errors): bool => preg_match('/\AToo many sign-in attempts\. Please try again in \d+ seconds\.\z/', $errors->first('email')) === 1);
    }

    private function assertChecked(TestResponse $response): void
    {
        $response->assertSessionHas('errors', static fn (ViewErrorBag $errors): bool => str_starts_with($errors->first('email'), "That email and password don't match."));
    }
}
