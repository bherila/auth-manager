<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\DirectoryAdminAuditLogger;
use BWH\AuthManager\Services\InvitationAgent\Grant;
use BWH\AuthManager\Services\InvitationAgent\Runner;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Support\Mount;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

final class InvitationAgentController
{
    public function __construct(private readonly DirectoryAdminAuditLogger $audit) {}

    public function connect(Request $request, RegisteredApplication $application, ProviderAdministrators $administrators, Grant $grant, Runner $runner): JsonResponse
    {
        $request->validate(['consent' => ['required', 'accepted']]);
        $actor = $request->user();
        $current = $administrators->actor(collect([$actor->fresh()])->filter(), $actor, $request, recent: true);
        try {
            // Check the actual PHP worker, including executable access, before sharing a token.
            $ready = $runner->run('() => 1', [], static fn () => null) === 1;
        } catch (\Throwable) {
            $ready = false;
        }
        abort_unless($ready, 503, __('Invitation runtime unavailable. Check the build, Node and PHP process permissions.'));

        $token = $grant->issue($current, $application);
        $this->audit->record($request, $current, $current, 'invitation_agent_connected', ['application' => $application->key]);

        return response()->json([
            'token' => $token,
            'endpoint' => Mount::path('/api/mcp/invitations'),
        ])->header('Cache-Control', 'private, no-store');
    }

    public function revoke(Request $request, RegisteredApplication $application, Grant $grant): JsonResponse
    {
        $grant->revoke($request->user(), $application);
        $this->audit->record($request, $request->user(), $request->user(), 'invitation_agent_revoked', ['application' => $application->key]);

        return response()->json(['revoked' => true]);
    }
}
