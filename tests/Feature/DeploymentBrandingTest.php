<?php

namespace Tests\Feature;

use BWH\Auth\Mail\TwoFactorLoginMail;
use BWH\Auth\Models\TwoFactorAttempt;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\DeploymentBranding;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Laravel\Passport\Client;
use Tests\TestCase;

class DeploymentBrandingTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        config(['app.key' => 'base64:'.base64_encode(str_repeat('x', 32))]);
        $this->withoutVite();
    }

    private function branding(): void
    {
        config([
            'app.name' => 'Example Identity', 'app.url' => 'https://id.example.test',
            'branding.enabled' => true,
            'branding.logo_light' => '/branding/logo-light.svg',
            'branding.logo_dark' => '/branding/logo-dark.svg',
            'branding.favicon' => '/branding/favicon.ico',
            'branding.stylesheet' => '/branding/theme.css',
        ]);
    }

    public function test_generic_defaults_ignore_browser_branding_and_preserve_native_login_contract(): void
    {
        $this->get('/login?branding=enabled&logo=https://untrusted.example.test/logo.svg')->assertOk()
            ->assertSee('<title>Sign in</title>', false)->assertDontSee('untrusted.example.test')
            ->assertDontSee('provider-brand flex')->assertSee('id="password-login-form"', false)
            ->assertSee('name="_token"', false)->assertSee('id="passkey-login-mount"', false)
            ->assertSee('id="email-code-login-mount"', false);
    }

    public function test_title_escapes_the_deployment_name_exactly_once(): void
    {
        $this->branding();
        config(['app.name' => 'Rock & Roll <Identity>']);
        $this->get('/login')->assertOk()
            ->assertSee('<title>Sign in — Rock &amp; Roll &lt;Identity&gt;</title>', false)->assertDontSee('&amp;amp;', false);
        $this->get('/')->assertOk()->assertSee('<title>Rock &amp; Roll &lt;Identity&gt;</title>', false);
    }

    public function test_branded_login_passkeys_and_consent_share_name_theme_and_safe_assets(): void
    {
        $this->branding();
        $this->get('/login')->assertOk()->assertSee('<title>Sign in — Example Identity</title>', false)
            ->assertSee('/branding/logo-light.svg')->assertSee('/branding/logo-dark.svg')
            ->assertSee('dark:hidden')->assertSee('dark:block')->assertSee('alt=""', false)
            ->assertSee('/branding/favicon.ico')->assertSee('/branding/theme.css')
            ->assertSee('id="password-login-form"', false)->assertSee('name="password"', false);
        $user = User::factory()->create(['user_role' => 'user']);
        $this->actingAs($user)->get('/settings/passkeys')->assertOk()->assertSee('Example Identity')->assertSee('/branding/logo-light.svg');
        $request = Request::create('/oauth/authorize', 'GET', ['state' => 'example-state']);
        $client = new Client(['id' => 'example-client', 'name' => 'Example Application']);
        $html = view('oauth.authorize', ['client' => $client, 'request' => $request, 'authToken' => 'synthetic-token'])->render();
        $this->assertStringContainsString('/branding/logo-dark.svg', $html);
        $this->assertStringContainsString('Example Identity', $html);
        $this->assertStringContainsString('name="auth_token"', $html);
        $this->assertStringContainsString('name="_token"', $html);
        config(['branding.logo_dark' => null]);
        $this->assertSame(2, substr_count($this->get('/login')->getContent(), 'src="/branding/logo-light.svg"'));
    }

    public function test_navigation_replaces_the_standalone_brand_even_when_the_logo_is_missing(): void
    {
        $this->branding();
        config(['branding.logo_includes_name' => true]);
        $this->get('/login')->assertOk()->assertSee('provider-brand flex');

        $this->actingAs(User::factory()->create(['user_role' => 'user']));
        $page = $this->get('/settings')->assertOk()
            ->assertDontSee('provider-brand flex')
            ->assertSeeInOrder(['data-provider-shell', '/branding/logo-light.svg', '/branding/logo-dark.svg', 'provider-app-switcher'])
            ->assertDontSee('>Example Identity</span>', false);
        $this->assertSame(2, substr_count($page->getContent(), 'alt="Example Identity"'));

        config(['branding.logo_includes_name' => false, 'branding.logo_dark' => null]);
        $icon = $this->get('/settings')->assertOk()->assertSee('>Example Identity</span>', false);
        $this->assertSame(2, substr_count($icon->getContent(), 'src="/branding/logo-light.svg"'));

        foreach ([null, 'https://untrusted.example.test/logo.svg'] as $path) {
            config(['branding.logo_light' => $path, 'branding.logo_includes_name' => true]);
            $this->get('/settings')->assertOk()->assertDontSee('provider-brand flex')
                ->assertDontSee('untrusted.example.test')
                ->assertSeeInOrder(['aria-hidden="true">E</span>', '>Example Identity</span>', 'provider-app-switcher'], false);
        }
    }

    public function test_a_wordmark_logo_carries_the_name_instead_of_repeating_it_beside_the_logo(): void
    {
        $this->branding();
        $printedName = '<span class="font-semibold">Example Identity</span>';

        // By default the logo is decorative and the name is printed beside it.
        $default = $this->get('/login')->assertOk()->getContent();
        $this->assertStringContainsString($printedName, $default);
        $this->assertSame(0, substr_count($default, 'alt="Example Identity"'));

        // A wordmark: both logo images carry the name, and it is not printed a second time.
        config(['branding.logo_includes_name' => true]);
        $wordmark = $this->get('/login')->assertOk()->getContent();
        $this->assertStringNotContainsString($printedName, $wordmark);
        $this->assertSame(2, substr_count($wordmark, 'alt="Example Identity"'));

        // The name is escaped once in the alt text.
        config(['app.name' => 'Rock & Roll <Identity>']);
        $this->get('/login')->assertOk()->assertSee('alt="Rock &amp; Roll &lt;Identity&gt;"', false);

        // Without a usable logo the setting changes nothing: the name stays visible.
        config(['app.name' => 'Example Identity', 'branding.logo_light' => 'https://untrusted.example.test/logo.svg', 'branding.logo_dark' => null]);
        $this->get('/login')->assertOk()->assertSee($printedName, false)->assertDontSee('untrusted.example.test');
    }

    public function test_assets_reject_remote_encoded_traversal_and_executable_paths_and_escape_name(): void
    {
        $this->branding();
        $branding = app(DeploymentBranding::class);
        foreach (['https://untrusted.example.test/logo.svg', '//untrusted.example.test/logo.svg', '/branding/../logo.svg', '/branding/%2e%2e/logo.svg', '/branding/logo.svg?x=1', '/branding/logo.svg#x', '/branding/logo.js', '/branding/logo.svg" onload="x', '/branding/a\\b.svg'] as $path) {
            config(['branding.logo_light' => $path]);
            $this->assertNull($branding->asset('logo_light'));
        }
        config(['branding.stylesheet' => '/branding/theme.js', 'app.name' => '<script>example</script>']);
        $this->assertNull($branding->asset('stylesheet'));
        $this->get('/login')->assertDontSee('<script>example</script>', false)->assertSee('&lt;script&gt;example&lt;/script&gt;', false);
        $this->get('/')->assertOk()->assertDontSee('<script>example</script>', false);
    }

    public function test_configured_colors_render_only_known_tokens_with_bounded_hsl_values(): void
    {
        $this->get('/login')->assertOk()->assertDontSee('--primary: 240', false);

        $this->branding();
        config(['branding.colors' => [
            'light' => ['primary' => '240 5.9% 10%', 'border' => ' 0  0%  85% ', 'navbar' => '0 0% 0%',
                'ring' => '361 0% 0%', 'input' => '0 0% 101%', 'card' => '0 0% 0%; } body { display: none',
                'muted' => 'red', 'background' => ['0 0% 99%']],
            'dark' => ['primary' => '0 0% 98%', 'accent' => '.5 3.7% 15.9%'],
        ]]);

        $this->assertSame(
            ":root:not(.dark) { --primary: 240 5.9% 10%; --border: 0 0% 85%; }\n:root.dark { --primary: 0 0% 98%; --accent: .5 3.7% 15.9%; }",
            app(DeploymentBranding::class)->colorStyles(),
        );
        // After the application bundle, so the colours apply, and before the stylesheet, so it still wins.
        $page = $this->get('/login')->assertOk()->getContent();
        $this->assertIsString($page);
        $this->assertMatchesRegularExpression('~<style[^>]*>:root:not\(\.dark\) \{ --primary: 240 5\.9% 10%;~', $page);
        $this->assertLessThan(strpos($page, '/branding/theme.css'), strpos($page, ':root:not(.dark)'));
        $this->assertStringNotContainsString('display: none', $page);
        $this->assertStringNotContainsString('--navbar: 0 0% 0%', $page);

        // Nothing usable, or branding off: no style element at all.
        config(['branding.colors' => ['light' => ['primary' => 'red'], 'dark' => 'not a list']]);
        $this->assertNull(app(DeploymentBranding::class)->colorStyles());
        config(['branding.colors' => ['light' => ['primary' => '240 5.9% 10%']], 'branding.enabled' => false]);
        $this->assertNull(app(DeploymentBranding::class)->colorStyles());
        $this->get('/login')->assertOk()->assertDontSee('--primary: 240', false);
    }

    public function test_unbranded_mail_uses_text_instead_of_an_external_logo(): void
    {
        config(['app.name' => 'Laravel', 'branding.enabled' => false]);
        $user = User::factory()->make(['name' => 'Example Person', 'email' => 'person@example.test']);
        $mail = new TwoFactorLoginMail($user, new TwoFactorAttempt(['code' => '123456']), 'https://id.example.test/confirm', 'https://id.example.test/report', 'Laravel');
        $html = $mail->render();
        $this->assertStringContainsString('Laravel', $html);
        $this->assertStringNotContainsString('laravel.com/img/', $html);
    }

    public function test_recovery_mail_uses_deployment_name_and_https_local_logo_without_request_host(): void
    {
        $this->branding();
        $user = User::factory()->make(['name' => 'Example Person', 'email' => 'person@example.test']);
        $attempt = new TwoFactorAttempt(['code' => '123456']);
        $mail = new TwoFactorLoginMail($user, $attempt, 'https://id.example.test/confirm', 'https://id.example.test/report', config('app.name'));
        $this->assertStringContainsString('Example Identity', $mail->envelope()->subject);
        $html = $mail->render();
        $this->assertStringContainsString('https://id.example.test/branding/logo-light.svg', $html);
        $this->assertStringContainsString('Example Identity', $html);
        foreach (['http://id.example.test', 'https://user@id.example.test', 'https://id.example.test/path', 'https://id.example.test?query=1'] as $url) {
            config(['app.url' => $url]);
            $this->assertNull(app(DeploymentBranding::class)->emailLogo());
        }
    }
}
