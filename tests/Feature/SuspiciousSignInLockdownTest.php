<?php

namespace Tests\Feature;

use BWH\Auth\Mail\TwoFactorLoginMail;
use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\Auth\Services\TwoFactorService;
use BWH\AuthManager\Listeners\LockDownReportedAccount;
use BWH\AuthManager\Mail\SuspiciousSignInAlertMail;
use BWH\AuthManager\Mail\SuspiciousSignInNoticeMail;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\TrustedDevice;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthTokenRevocationService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use RuntimeException;
use Tests\TestCase;

/** "This wasn't me" on an emailed sign-in code signs the account out everywhere (docs/account-security.md). */
final class SuspiciousSignInLockdownTest extends TestCase
{
    use RefreshDatabase;

    private const EVENT = 'BWH\\Auth\\Events\\TwoFactorReportedSuspicious';

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Mail::fake();
        config(['auth-manager.security_alerts.recipients' => ['security-one@example.test', 'security-two@example.test']]);
    }

    public function test_the_notice_links_to_the_configured_application_url_whatever_host_the_report_names(): void
    {
        $this->requireLibraryEvent();
        config(['auth-manager.sign_in.password_reset' => true, 'app.url' => 'https://id.example.test']);
        $attempt = $this->challenge($this->person('owner@example.test'));
        $report = (string) parse_url($this->emailedReportUrl($attempt), PHP_URL_PATH).'?'.parse_url($this->emailedReportUrl($attempt), PHP_URL_QUERY);

        $this->post('https://other.example.test'.$report)->assertOk();

        Mail::assertSent(SuspiciousSignInNoticeMail::class, fn (SuspiciousSignInNoticeMail $mail): bool => $mail->passwordResetUrl === 'https://id.example.test/forgot-password');
    }

    public function test_a_configured_reset_address_that_names_its_own_host_keeps_it_on_the_application_urls_scheme(): void
    {
        $this->requireLibraryEvent();
        config([
            'auth-manager.sign_in.password_reset' => true, 'app.url' => 'https://id.example.test',
            'bherila-auth.password_resets.request_url' => '//accounts.example.test/forgot-password',
        ]);
        $attempt = $this->challenge($this->person('owner@example.test'));

        $this->post($this->emailedReportUrl($attempt))->assertOk();

        Mail::assertSent(SuspiciousSignInNoticeMail::class, fn (SuspiciousSignInNoticeMail $mail): bool => $mail->passwordResetUrl === 'https://accounts.example.test/forgot-password');
    }

    public function test_the_emailed_report_link_signs_the_account_out_everywhere_and_tells_everyone(): void
    {
        $this->requireLibraryEvent();
        config(['auth-manager.sign_in.password_reset' => true]);
        [$user, $other] = [$this->person('owner@example.test'), $this->person('bystander@example.test')];
        $this->giveSessionsAndDevices($user);
        $this->giveSessionsAndDevices($other);
        $before = $user->only(['credential_version', 'remember_token']);
        $attempt = $this->challenge($user);
        $pending = $this->challenge($user);

        $this->post($this->emailedReportUrl($attempt))->assertOk();

        $user->refresh();
        $this->assertSame($before['credential_version'] + 1, (int) $user->credential_version);
        $this->assertNotSame($before['remember_token'], $user->remember_token);
        $this->assertSame(0, DB::table('sessions')->where('user_id', $user->getKey())->count());
        $this->assertSame(0, TrustedDevice::query()->where('user_id', $user->getKey())->count());
        $this->assertFalse(TwoFactorAttempt::query()->whereKey($pending->getKey())->exists());
        $this->assertTrue(AuthAuditLog::query()->where('user_id', $user->getKey())->where('event', 'suspicious_sign_in_lockdown')->exists());

        // Nobody else is touched.
        $this->assertSame(1, DB::table('sessions')->where('user_id', $other->getKey())->count());
        $this->assertSame(1, TrustedDevice::query()->where('user_id', $other->getKey())->count());

        Mail::assertSent(SuspiciousSignInNoticeMail::class, fn (SuspiciousSignInNoticeMail $mail): bool => $mail->hasTo('owner@example.test')
            && $mail->ipAddress === '203.0.113.7'
            && str_contains((string) $mail->passwordResetUrl, '/forgot-password'));
        Mail::assertSent(SuspiciousSignInNoticeMail::class, 1);
        foreach (['security-one@example.test', 'security-two@example.test'] as $operator) {
            Mail::assertSent(SuspiciousSignInAlertMail::class, fn (SuspiciousSignInAlertMail $mail): bool => $mail->hasTo($operator)
                && $mail->accountEmail === 'owner@example.test');
        }
        Mail::assertSent(SuspiciousSignInAlertMail::class, 2);
    }

    public function test_withdrawing_with_the_token_alone_locks_nothing_down(): void
    {
        $this->requireLibraryEvent();
        $user = $this->person('owner@example.test');
        $this->giveSessionsAndDevices($user);
        $version = (int) $user->credential_version;
        $attempt = $this->challenge($user);

        $this->post('/api/auth/two-factor/report/'.$attempt->token)->assertOk();

        $this->assertSame($version, (int) $user->refresh()->credential_version);
        $this->assertSame(1, DB::table('sessions')->where('user_id', $user->getKey())->count());
        $this->assertSame(1, TrustedDevice::query()->where('user_id', $user->getKey())->count());
        Mail::assertNotSent(SuspiciousSignInNoticeMail::class);
        Mail::assertNotSent(SuspiciousSignInAlertMail::class);
    }

    public function test_the_listener_locks_down_from_the_event_properties_alone(): void
    {
        $user = $this->person('owner@example.test');
        $this->giveSessionsAndDevices($user);
        $version = (int) $user->credential_version;
        $attempt = TwoFactorAttempt::createForUser($user, '203.0.113.7', 'Synthetic browser');

        app(LockDownReportedAccount::class)->handle((object) ['user' => $user, 'attempt' => $attempt]);

        $this->assertSame($version + 1, (int) $user->refresh()->credential_version);
        $this->assertSame(0, DB::table('sessions')->where('user_id', $user->getKey())->count());
        $this->assertSame(0, TrustedDevice::query()->where('user_id', $user->getKey())->count());
        Mail::assertSent(SuspiciousSignInNoticeMail::class, 1);
        Mail::assertSent(SuspiciousSignInAlertMail::class, 2);
    }

    public function test_with_no_alert_list_only_the_owner_is_mailed(): void
    {
        config(['auth-manager.security_alerts.recipients' => []]);
        $user = $this->person('owner@example.test');
        $attempt = TwoFactorAttempt::createForUser($user, '203.0.113.7', 'Synthetic browser');

        app(LockDownReportedAccount::class)->handle((object) ['user' => $user, 'attempt' => $attempt]);

        Mail::assertSent(SuspiciousSignInNoticeMail::class, 1);
        Mail::assertNotSent(SuspiciousSignInAlertMail::class);
    }

    public function test_a_failed_sign_out_still_alerts_the_operators_and_does_not_break_the_report(): void
    {
        $user = $this->person('owner@example.test');
        $attempt = TwoFactorAttempt::createForUser($user, '203.0.113.7', 'Synthetic browser');
        $this->mock(OAuthTokenRevocationService::class)->shouldReceive('forSubject')->andThrow(new RuntimeException('Synthetic revocation failure'));

        app(LockDownReportedAccount::class)->handle((object) ['user' => $user, 'attempt' => $attempt]);

        Mail::assertNotSent(SuspiciousSignInNoticeMail::class);
        Mail::assertSent(SuspiciousSignInAlertMail::class, fn (SuspiciousSignInAlertMail $mail): bool => ! $mail->lockedDown);
        Mail::assertSent(SuspiciousSignInAlertMail::class, 2);
        (new SuspiciousSignInAlertMail('owner@example.test', now(), null, null, false))->assertSeeInText('it is still open');
    }

    public function test_an_event_without_an_account_and_attempt_is_ignored(): void
    {
        $user = $this->person('owner@example.test');
        $version = (int) $user->credential_version;

        app(LockDownReportedAccount::class)->handle((object) ['user' => $user, 'attempt' => null]);

        $this->assertSame($version, (int) $user->refresh()->credential_version);
        Mail::assertNothingSent();
    }

    public function test_the_owner_notice_counts_as_mail_about_the_account_address(): void
    {
        $this->assertContains(OutboundMailMessage::KIND_SUSPICIOUS_SIGN_IN_NOTICE, OutboundMailMessage::ACCOUNT_KINDS);
    }

    public function test_both_mails_render_without_the_reset_link_when_reset_is_off(): void
    {
        $notice = new SuspiciousSignInNoticeMail(Carbon::parse('2026-12-10 15:00'), null, null);
        $notice->assertSeeInHtml('signed you out everywhere');
        $notice->assertDontSeeInHtml('href=');
        $notice->assertSeeInText('please change it now.');

        $alert = new SuspiciousSignInAlertMail('owner@example.test', Carbon::parse('2026-12-10 15:00'), '203.0.113.7', null);
        $alert->assertSeeInHtml('owner@example.test');
        $alert->assertSeeInText('Browser: unknown');
    }

    private function requireLibraryEvent(): void
    {
        if (! class_exists(self::EVENT)) {
            $this->markTestSkipped('The pinned bherila/auth-laravel does not dispatch '.self::EVENT.' yet.');
        }
    }

    private function person(string $email): User
    {
        return User::factory()->create(['email' => $email, 'user_role' => 'user', 'remember_token' => 'synthetic-remember-token']);
    }

    private function giveSessionsAndDevices(User $user): void
    {
        DB::table('sessions')->insert([
            'id' => 'synthetic-session-'.$user->getKey(),
            'user_id' => $user->getKey(),
            'ip_address' => '198.51.100.1',
            'user_agent' => 'Synthetic browser',
            'payload' => '',
            'last_activity' => now()->getTimestamp(),
        ]);
        TrustedDevice::query()->create([
            'user_id' => $user->getKey(),
            'token_hash' => hash('sha256', 'synthetic-'.$user->getKey()),
            'credential_version' => (int) $user->credential_version,
            'user_agent' => 'Synthetic browser',
            'expires_at' => now()->addDays(30),
        ]);
    }

    private function challenge(User $user): TwoFactorAttempt
    {
        $request = Request::create('/login', 'POST', server: ['REMOTE_ADDR' => '203.0.113.7']);
        $request->setLaravelSession(app('session')->driver('array'));

        return app(TwoFactorService::class)->startChallenge($user, $request);
    }

    private function emailedReportUrl(TwoFactorAttempt $attempt): string
    {
        $url = null;
        Mail::assertSent(TwoFactorLoginMail::class, function (TwoFactorLoginMail $mail) use ($attempt, &$url): bool {
            if ((string) $mail->attempt->token === (string) $attempt->token) {
                $url = $mail->reportUrl;
            }

            return true;
        });
        $this->assertIsString($url);

        return (string) $url;
    }
}
