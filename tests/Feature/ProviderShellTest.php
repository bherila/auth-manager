<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthClientGrantService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use RuntimeException;
use Tests\TestCase;

/** Signed-in pages share one navigation: the application switcher, the account, and a sidebar. */
class ProviderShellTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
    }

    public function test_a_member_sees_their_own_pages_and_their_applications_in_the_switcher(): void
    {
        $person = User::factory()->create(['user_role' => 'user', 'name' => 'Pat Example']);
        $granted = $this->application('notes', 'Notes', 'https://notes.example.test/icon.png');
        $this->application('files', 'Files', null);
        app(OAuthClientGrantService::class)->grant((string) $person->id, $granted);

        $page = $this->actingAs($person)->get('/settings')->assertOk()
            ->assertSee('data-provider-shell', false)
            ->assertSee('data-nav="account" aria-current="page"', false)
            ->assertDontSee('data-nav="people"', false)
            ->assertDontSee('data-nav="audit-log"', false);

        $data = $this->shellData((string) $page->getContent());
        $this->assertSame([['key' => 'notes', 'name' => 'Notes', 'url' => 'https://notes.example.test/start']], $data['switcher']['applications']);
        $this->assertSame(['notes' => 'https://notes.example.test/icon.png'], $data['icons']);
        $this->assertSame('/applications', $data['switcher']['launcherPath']);
    }

    public function test_an_administrator_also_sees_administration_and_the_current_page(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);

        $this->actingAs($admin)->get('/admin/audit-log')->assertOk()
            ->assertSee('data-nav="audit-log" aria-current="page"', false)
            ->assertSee('data-nav="people"', false)
            ->assertSee('data-nav="mail-delivery"', false);
        $this->actingAs($admin)->get('/admin/users?tab=groups')->assertOk()
            ->assertSee('data-nav="groups" aria-current="page"', false)
            ->assertDontSee('data-nav="people" aria-current="page"', false);
    }

    public function test_mail_delivery_shows_an_administrator_how_many_emails_need_attention(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        $this->actingAs($admin)->get('/settings')->assertOk()->assertDontSee('needing attention');

        User::factory()->count(2)->create()->each->forceFill(['email_bounced_at' => now()])->each->save();
        $this->actingAs($admin)->get('/settings')->assertOk()
            ->assertSee('<span class="ui-count">2<span class="ui-sr-only"> needing attention</span></span>', false);
        $this->actingAs(User::factory()->create(['user_role' => 'user']))->get('/settings')->assertOk()->assertDontSee('needing attention');
    }

    public function test_pages_still_open_when_bounced_mail_cannot_be_counted(): void
    {
        $admin = User::factory()->create(['user_role' => 'admin']);
        DB::beforeExecuting(function (string $query): void {
            if (str_contains($query, 'outbound_mail_messages')) {
                throw new RuntimeException('The mail tables are unavailable.');
            }
        });

        $this->actingAs($admin)->get('/admin/audit-log')->assertOk()
            ->assertSee('data-nav="mail-delivery"', false)->assertDontSee('needing attention');
    }

    public function test_the_site_color_is_amber_unless_the_deployment_chooses_one(): void
    {
        foreach ([false, true] as $branded) {
            config(['branding.enabled' => $branded]);
            foreach (['forest', 'cobalt', 'olive', 'orchid'] as $accent) {
                config(['branding.accent' => $accent]);
                $this->get('/login')->assertOk()->assertSee('data-accent="'.$accent.'"', false);
            }
            foreach ([null, '', 'crimson', '"><script>', ['ocean']] as $accent) {
                config(['branding.accent' => $accent]);
                $this->get('/login')->assertSee('data-accent="amber"', false);
            }
        }
    }

    public function test_a_guest_gets_the_page_without_navigation(): void
    {
        $this->get('/')->assertOk()->assertDontSee('data-provider-shell', false)->assertDontSee('provider-shell-data', false);
    }

    public function test_artwork_that_is_not_https_never_reaches_the_switcher(): void
    {
        $person = User::factory()->create(['user_role' => 'user']);
        $client = $this->application('notes', 'Notes', 'http://notes.example.test/icon.png');
        app(OAuthClientGrantService::class)->grant((string) $person->id, $client);

        $data = $this->shellData((string) $this->actingAs($person)->get('/settings')->assertOk()->getContent());
        $this->assertSame([], $data['icons']);
    }

    public function test_arriving_from_an_application_offers_a_link_back_to_its_launch_url(): void
    {
        $person = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $person->id, $this->application('notes', 'Notes', null));

        $this->actingAs($person)->get('/settings')->assertOk()->assertDontSee('data-nav="back"', false);

        $this->actingAs($person)->get('/settings?from=notes')->assertOk()
            ->assertSee('<a href="https://notes.example.test/start" data-nav="back"', false)
            ->assertSee('Back to Notes');
        // The choice lasts the visit, across the provider's other pages.
        $this->actingAs($person)->get('/applications')->assertOk()->assertSee('Back to Notes');
    }

    public function test_a_referer_from_an_application_origin_counts_as_arriving_from_it(): void
    {
        $person = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $person->id, $this->application('notes', 'Notes', null));

        $this->actingAs($person)->get('/settings', ['Referer' => 'https://notes.example.test/pages/42'])->assertOk()
            ->assertSee('Back to Notes');
    }

    public function test_nothing_from_the_request_becomes_the_destination(): void
    {
        $person = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $person->id, $this->application('notes', 'Notes', null));
        $this->application('files', 'Files', null);

        $this->actingAs($person)->get('/settings?from=https%3A%2F%2Fevil.example.test%2F')->assertOk()->assertDontSee('data-nav="back"', false);
        $this->actingAs($person)->get('/settings', ['Referer' => 'https://evil.example.test/'])->assertOk()->assertDontSee('data-nav="back"', false);
        // An application the person holds no grant to is never offered.
        $this->actingAs($person)->get('/settings?from=files')->assertOk()->assertDontSee('data-nav="back"', false);
        $this->actingAs($person)->get('/settings', ['Referer' => 'https://files.example.test/'])->assertOk()->assertDontSee('data-nav="back"', false);
    }

    public function test_the_link_back_expires_after_an_hour(): void
    {
        $person = User::factory()->create(['user_role' => 'user']);
        app(OAuthClientGrantService::class)->grant((string) $person->id, $this->application('notes', 'Notes', null));

        $this->actingAs($person)->get('/settings?from=notes')->assertOk()->assertSee('Back to Notes');
        $this->travel(61)->minutes();
        $this->actingAs($person)->get('/settings')->assertOk()->assertDontSee('data-nav="back"', false);
    }

    /** @return array{switcher: array<string, mixed>, icons: array<string, string>} */
    private function shellData(string $html): array
    {
        $this->assertSame(1, preg_match('~<script type="application/json" id="provider-shell-data">(.*?)</script>~s', $html, $matches));

        return json_decode($matches[1], true, flags: JSON_THROW_ON_ERROR);
    }

    private function application(string $key, string $name, ?string $icon): string
    {
        $application = RegisteredApplication::query()->create(['key' => $key, 'name' => $name, 'launch_url' => "https://{$key}.example.test/start", 'enabled' => true]);
        $application->forceFill(['icon_url' => $icon])->save();
        $clientId = (string) Str::uuid();
        DB::table('oauth_clients')->insert([
            'id' => $clientId, 'name' => $name, 'secret' => null,
            'redirect_uris' => json_encode(["https://{$key}.example.test/callback"]),
            'grant_types' => json_encode(['authorization_code', 'refresh_token']),
            'revoked' => false, 'created_at' => now(), 'updated_at' => now(),
        ]);
        DB::table('registered_application_clients')->insert(['registered_application_id' => $application->id, 'oauth_client_id' => $clientId]);

        return $clientId;
    }
}
