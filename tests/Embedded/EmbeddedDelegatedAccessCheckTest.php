<?php

namespace Tests\Embedded;

/**
 * Embedded, the delegated access configuration is the package's own file (with the host's
 * overrides), not a file in the host's config directory, which the check used to require.
 */
final class EmbeddedDelegatedAccessCheckTest extends EmbeddedTestCase
{
    protected array $environment = [
        'AUTH_MANAGER_DELEGATED_ACCESS_APPLICATIONS' => 'example-app|https://app.example.test/application-access|3',
    ];

    public function test_the_check_validates_the_embedded_providers_configuration(): void
    {
        $this->artisan('auth-manager:delegated-access:check', ['--show' => true])
            ->expectsOutputToContain('1 configured')
            ->expectsOutputToContain('https://app.example.test/application-access')
            ->assertSuccessful();
    }

    public function test_the_check_applies_the_hosts_overrides(): void
    {
        config(['auth-manager-embedded.config.delegated-access.applications' => ['other-app' => [
            'endpoint' => 'https://other.example.test/application-access', 'contract_version' => 3,
        ]]]);

        $this->artisan('auth-manager:delegated-access:check', ['--show' => true])
            ->expectsOutputToContain('takes precedence')
            ->expectsOutputToContain('https://other.example.test/application-access')
            ->assertSuccessful();
    }

    public function test_the_check_refuses_a_malformed_list(): void
    {
        $_ENV['AUTH_MANAGER_DELEGATED_ACCESS_APPLICATIONS'] = $_SERVER['AUTH_MANAGER_DELEGATED_ACCESS_APPLICATIONS'] = 'example-app|not-a-url|3';

        $this->artisan('auth-manager:delegated-access:check')->assertFailed();
    }
}
