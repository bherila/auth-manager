<?php

namespace Tests\Feature;

use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Storage;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\ClientRepository;
use Tests\TestCase;

class ApplicationIconTest extends TestCase
{
    use RefreshDatabase;

    private PassportClient $client;

    private RegisteredApplication $appEntry;

    private const UPLOAD = '/api/reconciliation/application-icon';

    private const LOOKUP = '/api/reconciliation/application-artwork';

    protected function setUp(): void
    {
        parent::setUp();
        Storage::fake('local');
        config(['app.url' => 'https://identity.example.test', 'application-registry.icon_publishers' => ['notes']]);
        $this->client = app(ClientRepository::class)->createAuthorizationCodeGrantClient('Client', ['https://notes.example.test/callback']);
        $this->appEntry = RegisteredApplication::query()->create(['key' => 'notes', 'name' => 'Notes', 'launch_url' => 'https://notes.example.test/start', 'enabled' => true]);
        $this->appEntry->clients()->attach($this->client->id);
    }

    private function png(int $size = 32): string
    {
        $image = imagecreatetruecolor($size, $size);
        ob_start();
        imagepng($image);

        return ob_get_clean();
    }

    private function upload(string $bytes, string $type = 'image/png'): TestResponse
    {
        return $this->call('POST', self::UPLOAD, [], [], [], [
            'CONTENT_TYPE' => $type, 'HTTP_ACCEPT' => 'application/json',
            'PHP_AUTH_USER' => $this->client->id, 'PHP_AUTH_PW' => $this->client->plainSecret,
        ], $bytes);
    }

    public function test_publishes_only_its_own_normalized_image_and_discovers_exact_launch_urls(): void
    {
        $other = RegisteredApplication::query()->create(['key' => 'files', 'name' => 'Files', 'launch_url' => 'https://files.example.test', 'enabled' => true]);
        $png = $this->png();
        $digest = $this->upload($png.'ignored')->assertOk()->json('digest');
        $path = "/api/application-icons/{$digest}.png";
        $this->assertSame('https://identity.example.test'.$path, $this->appEntry->refresh()->icon_url);
        $this->assertNull($other->refresh()->icon_url);
        $image = $this->get($path)->assertOk()->assertHeader('Content-Type', 'image/png');
        $this->assertSame($digest, hash('sha256', $image->getContent()));
        $this->assertStringNotContainsString('ignored', $image->getContent());
        $this->assertSame($digest, $this->upload($png)->assertOk()->json('digest'));
        $this->assertDatabaseHas('auth_audit_log', ['event' => 'application_icon_published']);
        $this->postJson(self::LOOKUP, ['urls' => [$other->launch_url]])->assertUnauthorized();
        $this->withBasicAuth((string) $this->client->id, $this->client->plainSecret)
            ->postJson(self::LOOKUP, ['urls' => [$this->appEntry->launch_url, $other->launch_url.'/', $other->launch_url.'/other']])
            ->assertOk()->assertExactJson(['artwork' => [
                ['url' => $this->appEntry->launch_url, 'key' => 'notes', 'digest' => $digest],
                ['url' => $other->launch_url.'/', 'key' => 'files', 'digest' => null],
            ]]);
        $this->postJson(self::LOOKUP, ['urls' => [$other->launch_url]])->assertJsonPath('artwork.0.url', $other->launch_url);
        $other->update(['launch_url' => $other->launch_url.'/']);
        $this->postJson(self::LOOKUP, ['urls' => [rtrim($other->launch_url, '/')]])->assertJsonPath('artwork.0.url', rtrim($other->launch_url, '/'));
        $this->upload($this->png(64))->assertOk();
        $this->assertNotSame('https://identity.example.test'.$path, $this->appEntry->refresh()->icon_url);
        $this->get($path)->assertNotFound();
    }

    public function test_rejects_unapproved_disabled_unmapped_and_dynamic_applications(): void
    {
        $png = $this->png();
        $this->postJson(self::UPLOAD)->assertUnauthorized();
        config(['application-registry.icon_publishers' => ['other']]);
        $this->upload($png)->assertForbidden();
        config(['application-registry.icon_publishers' => ['notes']]);
        $this->appEntry->update(['enabled' => false]);
        $this->upload($png)->assertForbidden();
        $this->appEntry->update(['enabled' => true]);
        $this->appEntry->clients()->detach();
        $this->upload($png)->assertForbidden();
        $this->appEntry->clients()->attach($this->client->id);
        PassportClient::query()->whereKey($this->client->id)->update(['dynamically_registered_at' => now()]);
        $this->upload($png)->assertForbidden();
        $this->assertNull($this->appEntry->refresh()->icon_url);
    }

    public function test_bad_input_does_not_replace_a_working_icon(): void
    {
        $this->upload($this->png())->assertOk();
        $url = $this->appEntry->refresh()->icon_url;
        $this->upload('hello', 'text/plain')->assertStatus(415);
        $this->upload('bad image')->assertUnprocessable();
        $this->upload($this->png(513))->assertUnprocessable();
        $this->upload(str_repeat('x', 131073))->assertStatus(413);
        $this->assertSame($url, $this->appEntry->refresh()->icon_url);
    }

    public function test_discovery_rejects_disabled_callers_and_excludes_ambiguous_destinations(): void
    {
        $this->withBasicAuth((string) $this->client->id, $this->client->plainSecret);
        $request = ['urls' => [$this->appEntry->launch_url]];
        RegisteredApplication::query()->create(['key' => 'duplicate', 'name' => 'Other', 'launch_url' => $this->appEntry->launch_url, 'enabled' => true]);
        $this->postJson(self::LOOKUP, $request)->assertOk()->assertExactJson(['artwork' => []]);
        $this->postJson(self::LOOKUP, ['urls' => array_fill(0, 33, $this->appEntry->launch_url)])->assertUnprocessable();
        $this->appEntry->update(['enabled' => false]);
        $this->postJson(self::LOOKUP, $request)->assertForbidden();
    }
}
