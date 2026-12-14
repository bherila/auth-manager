<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApplicationIcons;
use BWH\AuthManager\Support\PublicAddresses;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Storage;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\ClientRepository;
use Tests\TestCase;

class ApplicationIconAdminTest extends TestCase
{
    use RefreshDatabase;

    private User $admin;

    private RegisteredApplication $notes;

    private PassportClient $client;

    protected function setUp(): void
    {
        parent::setUp();
        Storage::fake('local');
        config(['app.url' => 'https://identity.example.test', 'application-registry.icon_publishers' => ['notes']]);
        $this->admin = User::factory()->create(['user_role' => 'admin']);
        $this->client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Client', ['https://notes.example.test/callback']);
        $this->notes = RegisteredApplication::query()->create(['key' => 'notes', 'name' => 'Notes', 'launch_url' => 'https://notes.example.test/oauth/start', 'enabled' => true]);
        $this->notes->clients()->attach($this->client->id);
        $this->app->instance(PublicAddresses::class, new class extends PublicAddresses
        {
            public function resolve(string $host): array
            {
                return str_starts_with($host, 'internal.') ? [] : ['192.0.2.10'];
            }
        });
    }

    private function image(int $width, int $height, string $type = 'png'): string
    {
        $image = imagecreatetruecolor($width, $height);
        imagefill($image, 0, 0, imagecolorallocate($image, 200, 40, 40));
        ob_start();
        $type === 'jpeg' ? imagejpeg($image) : imagepng($image);

        return (string) ob_get_clean();
    }

    public function test_only_provider_administrators_manage_icons(): void
    {
        $person = User::factory()->create(['user_role' => 'user']);
        $this->putJson('/api/admin/applications/notes/icon', ['url' => 'https://cdn.example.test/icon.png'])->assertUnauthorized();
        $this->actingAs($person)->putJson('/api/admin/applications/notes/icon', ['url' => 'https://cdn.example.test/icon.png'])->assertForbidden();
        $this->actingAs($person)->postJson('/api/admin/applications/notes/icon/lookup')->assertForbidden();
        $this->assertNull($this->notes->refresh()->icon_url);
    }

    public function test_an_upload_is_fitted_onto_a_square_png_served_here_and_audited(): void
    {
        $file = UploadedFile::fake()->createWithContent('logo.jpg', $this->image(300, 150, 'jpeg'));
        $this->actingAs($this->admin)->post('/api/admin/applications/notes/icon/upload', ['icon' => $file], ['Accept' => 'application/json'])
            ->assertOk()->assertJsonPath('icon.source', 'upload');

        $url = (string) $this->notes->refresh()->icon_url;
        $this->assertStringStartsWith('https://identity.example.test/api/application-icons/', $url);
        $this->assertSame('upload', $this->notes->icon_source);
        $served = $this->get(substr($url, strlen('https://identity.example.test')))->assertOk()->getContent();
        $info = getimagesizefromstring($served);
        $this->assertSame([300, 300, IMAGETYPE_PNG], [$info[0], $info[1], $info[2]]);
        $this->assertDatabaseHas('auth_audit_log', ['event' => 'application_icon_changed', 'acting_user_id' => $this->admin->id]);
    }

    public function test_an_upload_that_is_not_an_image_changes_nothing(): void
    {
        $file = UploadedFile::fake()->createWithContent('logo.png', 'not an image');
        $this->actingAs($this->admin)->post('/api/admin/applications/notes/icon/upload', ['icon' => $file], ['Accept' => 'application/json'])
            ->assertUnprocessable();
        $this->assertNull($this->notes->refresh()->icon_url);
    }

    public function test_an_administrator_choice_wins_over_the_application_s_own_icon_until_removed(): void
    {
        $this->actingAs($this->admin)->putJson('/api/admin/applications/notes/icon', ['url' => 'https://cdn.example.test/notes.png'])
            ->assertOk()->assertJsonPath('icon.source', 'url');
        $this->publish($this->image(64, 64))->assertStatus(409);
        $this->assertSame('https://cdn.example.test/notes.png', $this->notes->refresh()->icon_url);

        $this->actingAs($this->admin)->deleteJson('/api/admin/applications/notes/icon')->assertOk()->assertJsonPath('icon.source', null);
        $this->assertNull($this->notes->refresh()->icon_url);
        $this->publish($this->image(64, 64))->assertOk();
        $this->assertSame('application', app(ApplicationIcons::class)->source($this->notes->refresh()));
    }

    public function test_a_custom_url_must_be_https_without_credentials(): void
    {
        foreach (['http://cdn.example.test/icon.png', 'https://user:pass@cdn.example.test/icon.png', 'javascript:alert(1)'] as $url) {
            $this->actingAs($this->admin)->putJson('/api/admin/applications/notes/icon', ['url' => $url])->assertUnprocessable();
        }
        $this->assertNull($this->notes->refresh()->icon_url);
    }

    public function test_a_row_saved_before_sources_were_recorded_reads_its_source_from_its_url(): void
    {
        $icons = app(ApplicationIcons::class);
        $this->notes->forceFill(['icon_url' => 'https://cdn.example.test/icon.png', 'icon_source' => null])->save();
        $this->assertSame('url', $icons->source($this->notes));
        $this->notes->forceFill(['icon_url' => 'https://identity.example.test/api/application-icons/'.str_repeat('a', 64).'.png'])->save();
        $this->assertSame('application', $icons->source($this->notes));
    }

    public function test_saving_the_registration_keeps_an_uploaded_icon_unless_its_address_changes(): void
    {
        $file = UploadedFile::fake()->createWithContent('logo.png', $this->image(64, 64));
        $this->actingAs($this->admin)->post('/api/admin/applications/notes/icon/upload', ['icon' => $file], ['Accept' => 'application/json'])->assertOk();
        $this->actingAs($this->admin)->putJson("/api/admin/applications/{$this->notes->id}", [
            'name' => 'Notes', 'launch_url' => 'https://notes.example.test/oauth/start', 'enabled' => true, 'client_ids' => [$this->client->id],
        ])->assertOk();
        $this->assertSame('upload', $this->notes->refresh()->icon_source);
    }

    public function test_lookup_lists_the_site_s_declared_icons_and_import_stores_one(): void
    {
        $touch = $this->image(180, 180);
        Http::fake([
            'https://notes.example.test/' => Http::response('<html><head>'
                .'<link rel="icon" href="/favicon-32.png" sizes="32x32">'
                .'<link rel="apple-touch-icon" href="/touch.png">'
                .'<link rel="manifest" href="/site.webmanifest">'
                .'<link rel="icon" href="javascript:alert(1)">'
                .'<link rel="icon" type="image/svg+xml" href="/icon.svg">'
                .'</head></html>', 200, ['Content-Type' => 'text/html; charset=utf-8']),
            'https://notes.example.test/site.webmanifest' => Http::response(['icons' => [['src' => 'icons/512.png', 'sizes' => '512x512', 'type' => 'image/png']]]),
            'https://notes.example.test/touch.png' => Http::response($touch, 200, ['Content-Type' => 'image/png']),
            '*' => Http::response('', 404),
        ]);

        $candidates = $this->actingAs($this->admin)->postJson('/api/admin/applications/notes/icon/lookup')->assertOk()->json('candidates');
        $this->assertSame([
            'https://notes.example.test/touch.png',
            'https://notes.example.test/icons/512.png',
            'https://notes.example.test/favicon-32.png',
            'https://notes.example.test/apple-touch-icon.png',
        ], array_column($candidates, 'url'));
        // The page itself, not the application's sign-in address, is what is read.
        Http::assertSent(fn (HttpRequest $request): bool => $request->url() === 'https://notes.example.test/');
        Http::assertNotSent(fn (HttpRequest $request): bool => str_contains($request->url(), '/oauth/start'));

        $this->actingAs($this->admin)->postJson('/api/admin/applications/notes/icon/import', ['url' => 'https://notes.example.test/touch.png'])
            ->assertOk()->assertJsonPath('icon.source', 'site');
        $this->assertSame('site', $this->notes->refresh()->icon_source);
        $imported = (string) $this->notes->icon_url;
        $this->assertStringStartsWith('https://identity.example.test/api/application-icons/', $imported);

        // An imported icon is the administrator's choice too.
        $this->publish($this->image(64, 64))->assertStatus(409);
        $this->assertSame($imported, $this->notes->refresh()->icon_url);
        $this->assertSame('site', $this->notes->icon_source);
    }

    public function test_lookup_through_the_real_transport_treats_an_unreachable_site_as_offering_nothing(): void
    {
        // No fake: the pinned request goes through Guzzle's own handler selection, which must
        // accept the cURL options, and a refused connection is not an error.
        $this->app->instance(PublicAddresses::class, new class extends PublicAddresses
        {
            public function resolve(string $host): array
            {
                return ['127.0.0.1'];
            }
        });
        $this->notes->forceFill(['launch_url' => 'https://unreachable.example.test/start'])->save();

        $candidates = $this->actingAs($this->admin)->postJson('/api/admin/applications/notes/icon/lookup')->assertOk()->json('candidates');
        $this->assertSame(['https://unreachable.example.test/apple-touch-icon.png'], array_column($candidates, 'url'));
    }

    public function test_import_fetches_only_an_icon_the_site_offers(): void
    {
        Http::fake([
            'https://notes.example.test/' => Http::response('<link rel="apple-touch-icon" href="/touch.png">', 200, ['Content-Type' => 'text/html']),
            '*' => Http::response($this->image(64, 64), 200, ['Content-Type' => 'image/png']),
        ]);
        $this->actingAs($this->admin)->postJson('/api/admin/applications/notes/icon/import', ['url' => 'https://elsewhere.example.test/icon.png'])
            ->assertUnprocessable();
        Http::assertNotSent(fn (HttpRequest $request): bool => str_contains($request->url(), 'elsewhere'));
        $this->assertNull($this->notes->refresh()->icon_url);
    }

    public function test_lookup_refuses_a_site_that_does_not_resolve_to_public_addresses(): void
    {
        Http::fake();
        $this->notes->forceFill(['launch_url' => 'https://internal.example.test/start'])->save();
        $this->actingAs($this->admin)->postJson('/api/admin/applications/notes/icon/lookup')->assertUnprocessable();
        Http::assertNothingSent();
    }

    public function test_lookup_can_be_turned_off(): void
    {
        config(['application-registry.icon_lookup' => false]);
        Http::fake();
        $this->actingAs($this->admin)->postJson('/api/admin/applications/notes/icon/lookup')->assertNotFound();
        Http::assertNothingSent();
    }

    private function publish(string $bytes): TestResponse
    {
        return $this->call('POST', '/api/reconciliation/application-icon', [], [], [], [
            'CONTENT_TYPE' => 'image/png', 'HTTP_ACCEPT' => 'application/json',
            'PHP_AUTH_USER' => $this->client->id, 'PHP_AUTH_PW' => $this->client->plainSecret,
        ], $bytes);
    }
}
