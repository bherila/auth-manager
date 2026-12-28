<?php

namespace Tests\Feature;

use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Mail\AccessInvitationMail;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\AccessLists\LegacyAccessUpgrade;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryArchive;
use BWH\AuthManager\Services\DirectoryCopy\DirectoryTransfer;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Laravel\Passport\ClientRepository;
use Tests\TestCase;

/** The provider's sign-up page (docs/application-registration.md, "Sign-up page"). */
class ApplicationSignUpTest extends TestCase
{
    use RefreshDatabase;

    private const PAGE = '/sign-up/synthetic-app';

    private PassportClient $client;

    private RegisteredApplication $application;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
        Mail::fake();
        config(['mail.default' => 'smtp', 'auth-manager.application_registration.applications' => ['synthetic-app']]);
        $this->client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Synthetic Application', ['https://app.example.test/auth/callback']);
        $this->application = RegisteredApplication::query()->create(['key' => 'synthetic-app', 'name' => 'Synthetic Application', 'launch_url' => 'https://app.example.test', 'enabled' => true]);
        $this->application->clients()->attach($this->client->id);
        // Sign-up is on: the upgrade gives an application the operator listed an Everyone allow.
        app(LegacyAccessUpgrade::class)->run();
        $this->application = $this->application->fresh();
    }

    public function test_the_page_and_emails_say_which_service_signs_you_in_when_it_is_not_the_application_itself(): void
    {
        config(['app.name' => 'Synthetic Provider']);

        $this->get(self::PAGE)->assertSee('Synthetic Application uses Synthetic Provider for sign-in.');
        $this->assertStringContainsString('Synthetic Application uses Synthetic Provider for sign-in.', (new AccessInvitationMail('Synthetic Application', 'https://example.test/l', 3, true))->render());
        $this->assertStringContainsString('Synthetic Application uses Synthetic Provider for sign-in.', (new AccessInvitationMail('Synthetic Application', 'https://example.test/l', 3))->render());
    }

    public function test_the_sign_in_sentence_is_dropped_when_the_application_is_the_provider_itself(): void
    {
        config(['app.name' => '  synthetic APPLICATION ']);

        $this->get(self::PAGE)->assertOk()
            ->assertSee("Enter your email address and we'll send you a link to finish signing up.")
            ->assertDontSee('for sign-in.');
        foreach ([true, false] as $registration) {
            $this->assertStringNotContainsString('for sign-in.', (new AccessInvitationMail('Synthetic Application', 'https://example.test/l', 3, $registration))->render());
        }
    }

    public function test_sign_up_email_has_a_separate_label_and_full_width_field(): void
    {
        $page = $this->get(self::PAGE)->assertOk()->getContent();

        $this->assertMatchesRegularExpression('/<label\b[^>]*for="sign-up-email"[^>]*>Email<\/label>\s*<input\b/', $page);
        $this->assertSame(1, preg_match('/<input\b[^>]*\bid="sign-up-email"[^>]*>/', $page, $field));
        $this->assertStringContainsString('name="email"', $field[0]);
        $this->assertMatchesRegularExpression('/\bclass="[^"]*\bw-full\b/', $field[0]);
    }

    /**
     * Every state of the sign-up page sits in the same card as the sign-in page and the
     * sign-up link it leads to, with the shared primary button rather than a bare outline.
     */
    public function test_every_sign_up_state_uses_the_sign_in_card_and_primary_button(): void
    {
        $assertCard = function (string $page, string $state): void {
            $this->assertStringContainsString('data-test="sign-up-card"', $page, "{$state}: not in the card.");
            $this->assertStringNotContainsString('rounded border px-4 py-2', $page, "{$state}: a bare outline button.");
        };

        $assertCard($this->get(self::PAGE)->assertOk()->getContent(), 'signed out');
        $this->post(self::PAGE, ['email' => 'Newcomer@example.test'])->assertRedirect(self::PAGE);
        $assertCard($this->get(self::PAGE)->assertOk()->assertSee('data-test="sign-up-sent"', false)->getContent(), 'link sent');

        $person = User::factory()->create(['user_role' => 'user']);
        $this->actingAs($person)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $person->credential_version]);

        $assertCard($this->get(self::PAGE)->assertOk()->assertSee('Sign up with this account')->getContent(), 'signed in');
        $this->post(self::PAGE)->assertRedirect(self::PAGE);
        $joined = $this->get(self::PAGE)->assertOk()->assertSee('data-test="sign-up-joined"', false)->getContent();
        $assertCard($joined, 'joined');
        $this->assertMatchesRegularExpression('/<a\b[^>]*href="https:\/\/app\.example\.test[^"]*"[^>]*class="[^"]*\bbg-primary\b/', $joined);
    }

    /** The link is opened later and elsewhere, so it goes to the configured address whichever host was asked. */
    public function test_the_emailed_link_is_on_the_configured_application_url_whatever_host_the_request_names(): void
    {
        config(['app.url' => 'https://id.example.test/']);

        $this->post('https://other.example.test'.self::PAGE, ['email' => 'newcomer@example.test'])->assertRedirect();

        $link = Mail::sent(AccessInvitationMail::class)->sole()->link;
        $this->assertStringStartsWith('https://id.example.test/invitations/', $link);
        $this->assertStringNotContainsString('other.example.test', $link);
        $this->get((string) parse_url($link, PHP_URL_PATH))->assertOk();
    }

    public function test_someone_without_an_account_signs_up_through_an_emailed_link_and_is_admitted_as_a_registration(): void
    {
        $this->get(self::PAGE)->assertOk()->assertSee('Sign up for Synthetic Application')->assertSee('Email me a link');

        $this->post(self::PAGE, ['email' => 'Newcomer@example.test'])->assertRedirect(self::PAGE)
            ->assertSessionHas('sign_up_sent', 'Newcomer@example.test');
        $invitation = AccessInvitation::query()->sole();
        $this->assertTrue($invitation->forRegistration());
        $this->assertNull($invitation->inviter_id);
        $this->assertNull($invitation->invite_code_id);
        $this->assertNull($invitation->requesting_client_id);
        $this->assertFalse($invitation->link_handed_over);
        $this->assertDatabaseMissing('users', ['email' => 'Newcomer@example.test']);

        $path = $this->linkTo('Newcomer@example.test');
        $this->get($path)->assertOk()->assertSee('Sign up for Synthetic Application')->assertSee('Create your account to continue');
        $this->post($path.'/accept', ['name' => 'Example Newcomer', 'password' => 'a-new-password-example', 'password_confirmation' => 'a-new-password-example'])
            ->assertRedirect('/invitations/accepted');
        $this->get('/invitations/accepted')->assertOk()->assertSee("You're signed up")->assertSee('https://app.example.test');

        $person = User::query()->where('email', 'Newcomer@example.test')->sole();
        $this->assertNotNull($person->email_verified_at, 'Opening the emailed link proved the address.');
        $this->assertTrue(DB::table('oauth_client_grants')->where('subject', $person->id)->where('oauth_client_id', $this->client->id)->exists());
        $this->assertDatabaseHas('application_access_entries', ['subject' => $person->id, 'source' => ApplicationAccessEntry::SOURCE_REGISTRATION, 'source_id' => (string) $invitation->id]);
        $this->assertDatabaseHas('application_admissions', ['subject' => $person->id, 'source' => ApplicationAccessEntry::SOURCE_REGISTRATION, 'invited_by' => null]);

        $this->withBasicAuth((string) $this->client->id, (string) $this->client->plainSecret)
            ->getJson('/api/reconciliation/admissions?subject='.$person->providerSubject())
            ->assertOk()->assertJsonPath('admissions.0.source', 'registration');
    }

    public function test_the_page_answers_the_same_for_an_address_with_an_account_and_its_link_signs_up_that_account(): void
    {
        $existing = User::factory()->create(['email' => 'member@example.test', 'user_role' => 'user']);

        $this->post(self::PAGE, ['email' => 'member@example.test'])->assertRedirect(self::PAGE)
            ->assertSessionHas('sign_up_sent', 'member@example.test');
        $path = $this->linkTo('member@example.test');

        $this->get($path)->assertOk()->assertSee('An account with this address already exists. Sign in to it to continue.');
        $this->actingAs($existing)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $existing->credential_version]);
        $this->post($path.'/accept')->assertRedirect('/invitations/accepted');
        $this->assertSame(1, User::query()->where('email', 'member@example.test')->count());
        $this->assertNotNull(AccessInvitation::query()->sole()->accepted_at);
    }

    public function test_asking_again_replaces_the_pending_link(): void
    {
        $this->post(self::PAGE, ['email' => 'again@example.test']);
        $first = $this->linkTo('again@example.test');
        Mail::fake();
        $this->post(self::PAGE, ['email' => 'AGAIN@example.test']);
        $second = $this->linkTo('AGAIN@example.test');

        $this->assertNotSame($first, $second);
        $this->get($first)->assertNotFound();
        $this->get($second)->assertOk();
        $this->assertSame(1, AccessInvitation::query()->whereNotNull('pending_key')->count());
    }

    public function test_an_application_that_does_not_take_sign_ups_answers_not_found(): void
    {
        $this->get('/sign-up/unknown-app')->assertNotFound();

        config(['auth-manager.application_registration.applications' => []]);
        $this->get(self::PAGE)->assertNotFound()->assertSee('take sign-ups here');
        $this->post(self::PAGE, ['email' => 'nobody@example.test'])->assertNotFound();

        config(['auth-manager.application_registration.applications' => ['synthetic-app']]);
        app(ApplicationAccessLists::class)->remove($this->application, ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_EVERYONE));
        $this->get(self::PAGE)->assertNotFound();

        $this->assertSame(0, AccessInvitation::query()->count());
        Mail::assertNothingSent();
    }

    public function test_taking_sign_ups_does_not_let_the_application_create_identities_itself(): void
    {
        $this->assertFalse(Route::has('auth-manager.application-identities.store'));
        $this->assertFalse(Schema::hasTable('application_identity_registrations'));

        $this->withBasicAuth((string) $this->client->id, (string) $this->client->plainSecret)
            ->postJson('/api/application-identities', ['external_id' => '00000000-0000-4000-8000-000000000001',
                'name' => 'Synthetic Person', 'email' => 'synthetic@example.test', 'password_hash' => password_hash('a-password-example', PASSWORD_BCRYPT)])
            ->assertNotFound();
        $this->assertDatabaseMissing('users', ['email' => 'synthetic@example.test']);
    }

    public function test_rolling_back_the_drop_recreates_the_receipt_table_empty(): void
    {
        $migration = require database_path('migrations/2026_12_04_000001_drop_application_identity_registrations.php');

        $migration->down();
        $this->assertSame(['id', 'client_id', 'external_id', 'subject', 'request_digest', 'created_at', 'updated_at'], Schema::getColumnListing('application_identity_registrations'));
        $this->assertSame(0, DB::table('application_identity_registrations')->count());
        $migration->down();

        $migration->up();
        $this->assertFalse(Schema::hasTable('application_identity_registrations'));
        $migration->up();
    }

    public function test_a_link_stops_working_when_the_application_stops_taking_sign_ups(): void
    {
        $this->post(self::PAGE, ['email' => 'late@example.test']);
        $path = $this->linkTo('late@example.test');

        config(['auth-manager.application_registration.applications' => []]);

        $this->get($path)->assertNotFound();
        $this->post($path.'/accept', ['name' => 'Late Example', 'password' => 'a-new-password-example', 'password_confirmation' => 'a-new-password-example'])->assertNotFound();
        $this->assertDatabaseMissing('users', ['email' => 'late@example.test']);
    }

    public function test_no_link_is_created_when_email_cannot_be_delivered(): void
    {
        config(['mail.default' => 'log']);

        $this->post(self::PAGE, ['email' => 'nomail@example.test'])->assertSessionHasErrors('email');
        $this->assertSame(0, AccessInvitation::query()->count());
    }

    public function test_someone_signed_in_signs_up_with_their_account(): void
    {
        $person = User::factory()->create(['user_role' => 'user']);
        $this->actingAs($person)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $person->credential_version]);

        $this->get(self::PAGE)->assertOk()->assertSee('Sign up with this account');
        $this->post(self::PAGE)->assertRedirect(self::PAGE);

        // The sign-up is a person allow entry on the list, which grants the client.
        $this->assertDatabaseHas('application_access_entries', ['subject' => $person->id, 'source' => ApplicationAccessEntry::SOURCE_REGISTRATION]);
        $this->assertTrue(DB::table('oauth_client_grants')->where('subject', $person->id)->where('oauth_client_id', $this->client->id)->exists());
        $this->get(self::PAGE)->assertOk()->assertSee('You can sign in to Synthetic Application with this account.');
        $this->assertDatabaseHas('auth_audit_log', ['event' => 'application_sign_up_joined', 'user_id' => $person->id, 'succeeded' => true]);
        Mail::assertNothingSent();
    }

    public function test_a_deny_on_the_list_still_wins_for_someone_signed_in(): void
    {
        $person = User::factory()->create(['user_role' => 'user']);
        app(ApplicationAccessLists::class)->put($this->application, ApplicationAccessEntry::PRINCIPAL_PERSON, ApplicationAccessEntry::EFFECT_DENY, ApplicationAccessEntry::SOURCE_ADMINISTRATOR, subject: $person->id);
        app(ApplicationAccessLists::class)->reconcilePerson((string) $person->id, $this->application);
        $this->actingAs($person)->withSession([EnsureCredentialVersion::SESSION_KEY => (int) $person->credential_version]);

        $this->post(self::PAGE)->assertRedirect(self::PAGE)->assertSessionHas('sign_up_error');
        $this->assertFalse(DB::table('oauth_client_grants')->where('subject', $person->id)->exists());
    }

    public function test_a_directory_copy_carries_sign_up_links_and_a_version_5_archive_reads_with_none(): void
    {
        $this->post(self::PAGE, ['email' => 'copied@example.test']);
        $payload = app(DirectoryTransfer::class)->snapshot();
        $this->assertSame(base64_encode('1'), $payload['tables']['access_invitations'][0]['registration']);

        unset($payload['tables']['access_invitations'][0]['registration']);
        $bytes = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $version5 = json_encode(['format' => DirectoryArchive::FORMAT, 'version' => 5, 'sha256' => hash('sha256', $bytes), 'payload' => base64_encode($bytes)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $upgraded = DirectoryArchive::decode($version5)['payload'];

        $this->assertSame(base64_encode('0'), $upgraded['tables']['access_invitations'][0]['registration']);
        $columns = array_keys($upgraded['tables']['access_invitations'][0]);
        $this->assertSame(array_search('invite_code_id', $columns, true) + 1, array_search('registration', $columns, true));
    }

    private function linkTo(string $email): string
    {
        $link = null;
        Mail::assertSent(AccessInvitationMail::class, function (AccessInvitationMail $mail) use ($email, &$link): bool {
            if (! $mail->hasTo($email)) {
                return false;
            }
            $link = $mail->link;

            return $mail->registration && $mail->envelope()->subject === 'Finish signing up for Synthetic Application';
        });

        return (string) parse_url((string) $link, PHP_URL_PATH);
    }
}
