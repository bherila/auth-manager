<?php

namespace Tests\Embedded;

use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\Mount;

/** A member who signs in at the mount itself goes back to the host (docs/embedded-mode.md). */
final class EmbeddedHostHomeTest extends EmbeddedTestCase
{
    public function test_a_member_signed_in_at_the_mount_is_sent_to_the_hosts_home(): void
    {
        config(['auth-manager-embedded.home' => '/login']);
        $this->grantedClient('correct horse battery staple');

        // A guest still gets the provider's sign-in page.
        $this->freshRequest()->get('/auth')->assertOk()->assertViewIs('welcome');

        $session = $this->signIn('person@example.test');

        $this->freshRequest()->withCookie('auth_manager_session', $session)->get('/auth')
            ->assertRedirect(self::HOST.'/login');
        // The launcher stays reachable, and the host guard is never signed in.
        $this->freshRequest()->withCookie('auth_manager_session', $session)->get('/auth/applications')
            ->assertOk()->assertViewIs('welcome');
        $this->assertFalse(auth('web')->check());
    }

    public function test_administrators_keep_the_provider_home(): void
    {
        config(['auth-manager-embedded.home' => '/login']);
        app(EmbeddedContext::class)->run(fn (): User => User::factory()->create([
            'email' => 'admin@example.test', 'password' => 'correct horse battery staple', 'user_role' => 'admin']));

        $this->freshRequest()->withCookie('auth_manager_session', $this->signIn('admin@example.test'))->get('/auth')
            ->assertOk()->assertViewIs('welcome');
    }

    public function test_only_a_plain_root_relative_path_is_used(): void
    {
        foreach (['/login' => '/login', '/' => '/', '/app/start' => '/app/start'] as $home => $expected) {
            config(['auth-manager-embedded.home' => $home]);
            $this->assertSame($expected, Mount::hostHome());
        }
        foreach ([null, '', 'login', '//evil.example.test', 'https://evil.example.test/', '/login?next=x', '/a//b', '/\\evil', ' /login', ['/login']] as $home) {
            config(['auth-manager-embedded.home' => $home]);
            $this->assertNull(Mount::hostHome());
        }

        config(['auth-manager-embedded.home' => '/login', 'auth-manager-embedded.enabled' => false]);
        $this->assertNull(Mount::hostHome(), 'A standalone provider has no host to go back to.');
    }

    /** Signs in at the mount's own sign-in page and returns the provider session id. */
    private function signIn(string $email): string
    {
        $session = $this->providerSession($this->freshRequest()->get('/auth/login')->assertOk());
        $signedIn = $this->freshRequest()->withCookie('auth_manager_session', $session)
            ->post('/auth/login', ['email' => $email, 'password' => 'correct horse battery staple'])
            ->assertRedirect(self::HOST.'/auth');

        return $this->providerSession($signedIn);
    }
}
