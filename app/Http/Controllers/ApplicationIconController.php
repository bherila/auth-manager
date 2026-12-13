<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Middleware\AuthenticateReconciliationClient;
use BWH\AuthManager\Services\ApplicationIcons;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

final class ApplicationIconController
{
    public function publish(Request $request, ApplicationIcons $icons): JsonResponse
    {
        abort_unless($request->header('Content-Type') === 'image/png', 415);
        abort_if((int) $request->header('Content-Length') > 131072, 413);
        $bytes = stream_get_contents($request->getContent(true), 131073);

        return response()->json(['digest' => $icons->publish(
            $request->attributes->get(AuthenticateReconciliationClient::CLIENT_ATTRIBUTE), $bytes,
        )]);
    }

    public function artwork(Request $request, ApplicationIcons $icons): JsonResponse
    {
        abort_if(config('application-registry.icon_publishers', []) === [], 404);
        $icons->registration($request->attributes->get(AuthenticateReconciliationClient::CLIENT_ATTRIBUTE));
        $input = $request->validate(['urls' => ['required', 'array', 'list', 'max:32'], 'urls.*' => ['string', 'max:2048']]);

        return response()->json(['artwork' => $icons->artwork($input['urls'])]);
    }

    public function show(string $digest, ApplicationIcons $icons): Response
    {
        return response($icons->read($digest), 200, [
            'Content-Type' => 'image/png', 'Cache-Control' => 'public, max-age=31536000, immutable',
            'X-Content-Type-Options' => 'nosniff', 'Content-Security-Policy' => "default-src 'none'",
        ]);
    }
}
