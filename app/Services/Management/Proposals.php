<?php

namespace BWH\AuthManager\Services\Management;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Http\Controllers\AccessInvitationController;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\Mount;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Symfony\Component\HttpFoundation\Response;

final class Proposals
{
    public function __construct(private Plans $plans, private Configuration $configuration, private Connection $connections) {}

    private function owner(User $actor, array $grant): string
    {
        return 'agent:'.$actor->id.':'.$grant['digest'];
    }

    public function propose(User $actor, array $grant, string $operation, array $args): array
    {
        abort_unless($this->connections->current($actor) === $grant, 401);
        $plan = $this->describe($actor, $grant, $operation, $args);
        $preview = $this->plans->preview($this->owner($actor, $grant), $plan);
        AuthAuditLog::create(['acting_user_id' => $actor->id, 'event' => 'management_proposed', 'auth_method' => 'agent', 'succeeded' => true,
            'metadata' => ['operation' => $operation, 'application' => $grant['application']]]);

        return ['review' => Mount::path('/settings/management/'.$preview['preview_id']), ...$preview];
    }

    public function review(User $actor, string $id): array
    {
        $grant = $this->connections->current($actor);

        return $this->plans->read($this->owner($actor, $grant), $id);
    }

    private function describe(User $actor, array $grant, string $op, array $args): array
    {
        $app = $grant['application'];
        abort_unless(isset($this->connections->catalog($actor, $app)[$op]), 403);
        if ($app === null) {
            return $this->configuration->preview($op, $args);
        }
        $registration = RegisteredApplication::where('key', $app)->where('enabled', true)->firstOrFail();
        $details = ['application' => $app, 'registration' => $registration->id];
        if ($op === 'invitation.send') {
            $args = Validator::make(['data' => $args], [
                'data' => 'array:email,application_admin,workspaces', 'data.email' => 'required|string|email|max:255',
                'data.application_admin' => 'sometimes|boolean:strict', 'data.workspaces' => 'sometimes|array|list|max:10',
                'data.workspaces.*' => 'array:id,role', 'data.workspaces.*.id' => 'required|string|max:191|distinct',
                'data.workspaces.*.role' => 'required|string|max:64',
            ])->validate()['data'];
        } else {
            abort_unless(array_keys($args) === ['id'] && is_int($args['id']), 422);
            $invitation = $this->pending($actor, $app, $args['id']);
            $details += ['email' => $invitation->email, 'access' => $invitation->access, 'send_count' => $invitation->send_count, 'expires' => $invitation->expires_at->timestamp];
        }

        return ['operation' => $op, 'input' => $args, 'details' => $details];
    }

    private function pending(User $actor, string $app, int $id): AccessInvitation
    {
        $invite = AccessInvitation::whereKey($id)->where('application', $app)->where('inviter_id', $actor->id)->firstOrFail();
        abort_unless($invite->isPending() && ! $invite->requestedByApplication() && ! $invite->forRegistration() && ! $invite->fromCode(), 404);

        return $invite;
    }

    public function apply(Request $request, User $actor, string $id): Response
    {
        $grant = $this->connections->current($actor);
        $plan = $this->plans->consume($this->owner($actor, $grant), $id);
        $args = $plan['input'];
        $op = $plan['operation'];
        abort_unless($plan === $this->describe($actor, $grant, $op, $args), 409);
        $app = $grant['application'];
        if ($app === null) {
            $result = $this->configuration->apply($plan, $request);

            return response()->json($result)->header('Cache-Control', 'private, no-store');
        }

        // Only the reviewed payload reaches the existing delegated write and delivery checks.
        $controller = app(AccessInvitationController::class);
        $input = clone $request;
        $input->query->replace([]);
        $input->files->replace([]);
        $input->replace($args);
        $input->attributes->set('reviewed_invitation', $plan['details']);

        return match ($op) {
            'invitation.send' => $controller->store($input, $app),
            'invitation.resend' => $controller->resend($input, $app, $this->pending($actor, $app, $args['id'])),
            'invitation.revoke' => $controller->revoke($input, $app, $this->pending($actor, $app, $args['id'])),
        };
    }
}
