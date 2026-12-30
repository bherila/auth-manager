<?php

namespace Tests\Feature;

use BWH\Auth\Events\PasskeyRegistered;
use BWH\Auth\Models\PasskeyCredential;
use BWH\AuthManager\Mail\PasskeyAddedNoticeMail;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Mail\MailManager;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Password;
use Illuminate\Testing\TestResponse;
use RuntimeException;
use Symfony\Component\HttpFoundation\Response;
use Tests\TestCase;

/** docs/account-security.md, "After a forgotten password", and the email about a new passkey. */
final class PasskeyOfferTest extends TestCase
{
    use RefreshDatabase;
    use RequiresFederatedSignIn;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Mail::fake();
        config(['auth-manager.sign_in.password_reset' => true]);
    }

    public function test_the_page_offers_a_passkey_the_session_may_add_and_a_way_on(): void
    {
        $user = $this->person();
        $this->reset($user)->assertRedirect('/passkey-offer');

        $this->get('/passkey-offer')->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertSee('data-continue-url="'.route('auth-manager.home').'"', false)
            ->assertDontSee('data-application', false);
        $this->postJson('/api/passkeys/register/options')->assertOk()->assertJsonStructure(['challenge']);
    }

    public function test_revisiting_the_offer_continues_until_another_reset(): void
    {
        $user = $this->person();
        $this->reset($user)->assertRedirect('/passkey-offer');
        $this->get('/passkey-offer')->assertOk();
        $this->get('/passkey-offer')->assertRedirect(route('auth-manager.home'));

        $this->reset($user->refresh())->assertRedirect('/passkey-offer');
        $this->get('/passkey-offer')->assertOk();
    }

    public function test_someone_with_a_passkey_goes_straight_on(): void
    {
        $user = $this->person();
        $this->passkey($user);

        $this->reset($user)->assertRedirect(route('auth-manager.home'));
        $this->assertAuthenticatedAs($user);
    }

    public function test_the_page_leads_on_once_a_passkey_was_added_or_the_sign_in_is_no_longer_fresh(): void
    {
        $user = $this->person();
        $this->reset($user);
        $this->travel(16)->minutes();
        $this->get('/passkey-offer')->assertRedirect(route('auth-manager.home'));

        $this->travelBack();
        $this->get('/passkey-offer')->assertOk();
        $this->passkey($user);
        $this->get('/passkey-offer')->assertRedirect(route('auth-manager.home'));
    }

    public function test_it_is_not_offered_without_a_recovered_password_or_under_a_required_provider(): void
    {
        $this->get('/passkey-offer')->assertRedirect('/login');

        $user = $this->person();
        $this->post('/login', ['email' => $user->email, 'password' => 'synthetic-password']);
        $this->assertAuthenticatedAs($user);
        $this->get('/passkey-offer')->assertRedirect(route('auth-manager.home'));

        $this->reset($user);
        $this->requireFederation($user);
        $this->assertNotSame(200, $this->get('/passkey-offer')->getStatusCode());
    }

    public function test_the_owner_is_emailed_about_a_new_passkey_with_a_link_to_remove_it(): void
    {
        config(['app.url' => 'https://id.example.test']);
        $user = $this->person();

        event(new PasskeyRegistered($user, $this->passkey($user)));

        Mail::assertSent(PasskeyAddedNoticeMail::class, function (PasskeyAddedNoticeMail $mail) use ($user): bool {
            $mail->assertHasSubject('A passkey was added to your '.config('app.name').' account');
            $mail->assertSeeInHtml('https://id.example.test/settings/passkeys');
            $mail->assertSeeInText('https://id.example.test/settings/passkeys');
            // Whoever added the passkey chose its name.
            $mail->assertDontSeeInHtml('Synthetic passkey name');
            $mail->assertDontSeeInText('Synthetic passkey name');

            return $mail->hasTo($user->email);
        });
    }

    public function test_the_email_is_in_the_owners_language_and_recorded_for_delivery_feedback(): void
    {
        Mail::swap(new MailManager($this->app));
        $user = $this->person();
        $user->forceFill(['locale' => 'fr'])->save();

        event(new PasskeyRegistered($user, $this->passkey($user)));

        $message = OutboundMailMessage::query()->sole();
        $this->assertSame(OutboundMailMessage::KIND_PASSKEY_ADDED_NOTICE, $message->kind);
        $this->assertSame($user->id, $message->user_id);
        $this->assertContains(OutboundMailMessage::KIND_PASSKEY_ADDED_NOTICE, OutboundMailMessage::ACCOUNT_KINDS);
        $mail = Mail::mailer('array')->getSymfonyTransport()->messages()->sole()->getOriginalMessage();
        $this->assertStringStartsWith('Une clé d’accès a été ajoutée', (string) $mail->getSubject());
    }

    public function test_nothing_is_sent_about_a_passkey_that_was_rolled_back(): void
    {
        $user = $this->person();

        try {
            DB::transaction(function () use ($user): void {
                event(new PasskeyRegistered($user, $this->passkey($user)));
                Mail::assertNothingSent();
                throw new RuntimeException('Synthetic rollback');
            });
        } catch (RuntimeException) {
        }

        Mail::assertNothingSent();
    }

    public function test_a_failed_email_does_not_undo_the_passkey(): void
    {
        $user = $this->person();
        $passkey = $this->passkey($user);
        Mail::shouldReceive('to')->once()->andThrow(new RuntimeException('Synthetic mail failure'));

        event(new PasskeyRegistered($user, $passkey));

        $this->assertModelExists($passkey);
    }

    private function person(): User
    {
        return User::factory()->create(['email' => 'person@example.test', 'password' => 'synthetic-password', 'user_role' => 'user']);
    }

    private function passkey(User $user): PasskeyCredential
    {
        return PasskeyCredential::query()->create(['user_id' => $user->id, 'credential_id' => 'synthetic', 'public_key' => 'synthetic', 'counter' => 0, 'name' => 'Synthetic passkey name']);
    }

    /** @return TestResponse<Response> */
    private function reset(User $user): TestResponse
    {
        return $this->post('/reset-password', ['token' => Password::broker()->createToken($user), 'email' => $user->email,
            'password' => 'a-new-synthetic-password', 'password_confirmation' => 'a-new-synthetic-password']);
    }
}
