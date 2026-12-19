<?php

namespace BWH\AuthManager\Http\Controllers;

use Illuminate\Http\JsonResponse;

final class ApiCatalogController
{
    public function __invoke(string $api): JsonResponse
    {
        $definition = config('auth-manager.api_catalog.apis')[$api] ?? null;
        abort_unless($definition && $definition['enabled'] && ! ($definition['legacy'] ?? false), 404);

        return response()->json([
            'api' => $api,
            'name' => $definition['name'],
            'resources' => $definition['resources'],
            'scopes' => $definition['scopes'],
            'default_resource' => $definition['default_resource'],
            'fragment' => ['sha256' => $definition['fragment']['sha256']],
        ], 200, ['Cache-Control' => 'public, max-age=300']);
    }
}
