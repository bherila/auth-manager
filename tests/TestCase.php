<?php

namespace Tests;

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
}
