<?php

namespace Tests\Embedded;

use Illuminate\Testing\TestResponse;
use Tests\Concerns\ExercisesFederatedMcp;

final class EmbeddedFederatedMcpTest extends EmbeddedTestCase
{
    use ExercisesFederatedMcp;

    protected array $environment = [
        'AUTH_MANAGER_PROFILE' => 'resource',
        'AUTH_MANAGER_OAUTH_RESOURCE' => 'https://app.example.test/api/mcp',
    ];

    private function mcpBrowser(?TestResponse $previous = null): static
    {
        $this->freshRequest();
        if ($previous !== null) {
            $this->withCookie('auth_manager_session', $this->providerSession($previous));
        }

        return $this;
    }
}
