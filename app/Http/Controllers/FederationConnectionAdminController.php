<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\Connect\ConnectionRequests;
use BWH\AuthManager\Services\Federation\Connect\InstanceConnections;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Validation\Rule;

/**
 * An administrator's half of connecting two instances (docs/federation.md, "Connecting two
 * instances"), on both sides: asking to sign people in through another instance, and deciding on
 * another instance's request to do so through this one.
 */
final class FederationConnectionAdminController extends Controller
{
    public function __construct(
        private readonly InstanceConnections $connections,
        private readonly ConnectionRequests $requests,
    ) {}

    public function show(Request $request): JsonResponse
    {
        return $this->answer(['connection' => $this->connections->current($this->actor($request))]);
    }

    public function start(Request $request): JsonResponse
    {
        $input = $request->validate(['issuer' => ['required', 'string', 'max:255']]);
        $this->connections->start($request, $this->actor($request), $input['issuer']);

        return $this->answer(['connection' => $this->connections->current($this->actor($request))], 201);
    }

    public function status(Request $request): JsonResponse
    {
        return $this->answer(['status' => $this->connections->status($this->actor($request), $this->connection($request))]);
    }

    public function finish(Request $request): JsonResponse
    {
        $actor = $this->actor($request);
        // An existing provider keeps its rules; a new one starts with its first.
        $id = $this->connection($request);
        $current = $this->connections->current($actor);
        $rule = $current === null || $current['id'] !== $id || $current['reconnect'] ? null
            : FederationAdminController::newRule($request->validate(FederationAdminController::ruleRules(required: true)));
        $created = $this->connections->finish($request, $actor, $id, $rule);

        return $this->answer(['provider' => $created['provider']->key, 'rule' => $created['rule']?->getKey()], 201);
    }

    public function cancel(Request $request): Response
    {
        $this->connections->cancel($this->actor($request), $this->connection($request));

        return response()->noContent();
    }

    public function find(Request $request): JsonResponse
    {
        return $this->answer(['request' => $this->requests->describe($request, $this->actor($request), $this->code($request))]);
    }

    public function approve(Request $request): JsonResponse
    {
        $code = $this->code($request);
        $input = $request->validate([
            // The application shown as already connected, which this renews. Without it, a new one is registered.
            'renew' => ['sometimes', 'string', 'max:64', 'prohibits:access,group'],
            // Who may sign in through the other instance. One already registered keeps its access list.
            'access' => ['sometimes', 'string', Rule::in([ApplicationAccessEntry::PRINCIPAL_ALL_USERS, ApplicationAccessEntry::PRINCIPAL_GROUP, ConnectionRequests::NOBODY])],
            'group' => ['required_if:access,group', 'prohibited_unless:access,group', 'integer', 'min:1'],
        ]);
        $application = $this->requests->approve($request, $this->actor($request), $code,
            $input['renew'] ?? null, $input['access'] ?? null, isset($input['group']) ? (int) $input['group'] : null);

        return $this->answer(['application' => ['id' => (int) $application->getKey(), 'key' => $application->key, 'name' => $application->name]], 201);
    }

    public function deny(Request $request): Response
    {
        $this->requests->deny($request, $this->actor($request), $this->code($request));

        return response()->noContent();
    }

    /** The connection the page shows, which another tab may have replaced. */
    private function connection(Request $request): string
    {
        return $request->validate(['connection' => ['required', 'string', 'max:40']])['connection'];
    }

    private function code(Request $request): string
    {
        return $request->validate(['code' => ['required', 'string', 'max:40']])['code'];
    }

    private function actor(Request $request): User
    {
        /** @var User $actor */
        $actor = $request->user();

        return $actor;
    }

    /** @param array<string, mixed> $body */
    private function answer(array $body, int $status = 200): JsonResponse
    {
        return response()->json($body, $status)->header('Cache-Control', 'private, no-store');
    }
}
