<?php

namespace Tests;

use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\PublicAddresses;
use Illuminate\Foundation\Testing\TestCase as BaseTestCase;

abstract class TestCase extends BaseTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        // Reserved test names have no DNS records: treat them as public, and never look anything up.
        $this->app->instance(PublicAddresses::class, new class extends PublicAddresses
        {
            public function resolve(string $host): array
            {
                return filter_var(trim($host, '[]'), FILTER_VALIDATE_IP) !== false ? parent::resolve($host) : ['192.0.2.10'];
            }
        });
    }

    /**
     * Acting as someone who signed in just now: what changing a person's sign-in, giving access
     * and changing administrators ask of a provider administrator
     * (docs/account-security.md, "Signing in again"). `actingAs()` alone is a session of unknown age.
     */
    protected function recentlySignedIn(User $person): static
    {
        return $this->actingAs($person)->withSession([
            EnsureCredentialVersion::SESSION_KEY => (int) $person->credential_version,
            RequireRecentPasskeyAuthentication::SESSION_KEY => ['user_id' => (string) $person->id, 'authenticated_at' => now()->timestamp],
        ]);
    }
}
