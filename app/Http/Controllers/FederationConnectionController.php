<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Services\Federation\Connect\ConnectionRequests;
use BWH\AuthManager\Services\Federation\Connect\InstanceConnections;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * What another Auth Manager instance calls to connect to this one (docs/federation.md,
 * "Connecting two instances"). Anyone may open a request; it does nothing until an administrator
 * here approves it. The device code is the only credential for reading and collecting it. The other
 * way round, an instance this one asked checks that the request is really from here.
 */
final class FederationConnectionController extends Controller
{
    public function __construct(
        private readonly ConnectionRequests $connections,
        private readonly InstanceConnections $asked,
    ) {}

    public function instance(): JsonResponse
    {
        return $this->answer($this->connections->instance());
    }

    public function open(Request $request): JsonResponse
    {
        $input = $request->validate([
            'issuer' => ['required', 'string', 'max:255'],
            // Shown to the administrator who decides: no control or direction-changing characters.
            'name' => ['required', 'string', 'max:120', 'not_regex:/\p{C}/u'],
            'redirect_uri' => ['required', 'string', 'max:500'],
        ]);

        return $this->answer($this->connections->open($input['issuer'], $input['name'], $input['redirect_uri']), 201);
    }

    public function status(Request $request): JsonResponse
    {
        return $this->answer($this->connections->status($this->deviceCode($request)) ?? ['status' => 'expired', 'expires_in' => 0]);
    }

    public function collect(Request $request): JsonResponse
    {
        $client = $this->connections->collect($request, $this->deviceCode($request));
        abort_if($client === null, 409, __('This connection is not approved, or has expired.'));

        return $this->answer($client);
    }

    public function confirm(Request $request): JsonResponse
    {
        $input = $request->validate([
            'request' => ['required', 'string', 'regex:/\A[0-9a-f]{64}\z/'],
            'issuer' => ['required', 'string', 'max:255'],
        ]);

        return $this->answer(['confirmed' => $this->asked->confirms($input['request'], $input['issuer'])]);
    }

    private function deviceCode(Request $request): string
    {
        return $request->validate(['device_code' => ['required', 'string', 'max:128']])['device_code'];
    }

    /** @param array<string, mixed> $body */
    private function answer(array $body, int $status = 200): JsonResponse
    {
        return response()->json($body, $status)->header('Cache-Control', 'private, no-store');
    }
}
