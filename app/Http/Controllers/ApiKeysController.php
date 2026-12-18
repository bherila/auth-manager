<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Services\ApiAuthorization\ApiSigningKeys;
use Illuminate\Http\JsonResponse;

final class ApiKeysController
{
    public function __invoke(ApiSigningKeys $keys): JsonResponse
    {
        abort_unless(array_any(config('auth-manager.api_catalog.apis'), static fn ($api) => $api['enabled'] && ! ($api['legacy'] ?? false)), 404);

        return response()->json(['keys' => $keys->published()], 200, [
            'Cache-Control' => 'public, max-age=600', 'X-Content-Type-Options' => 'nosniff',
        ]);
    }
}
