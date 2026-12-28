<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Invitations\InvitationGroups;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * An application's invitations and the access groups each gives, for provider administrators: those
 * sent from the provider's pages, from an invite code, and by the application itself. Only the groups
 * can be changed here (docs/access-groups.md, "Joining by invitation").
 */
class InvitationGroupsController extends Controller
{
    /** Accepted invitations listed, newest first, among those that had groups to give. */
    private const ACCEPTED = 20;

    public function __construct(private readonly InvitationGroups $groups) {}

    public function index(RegisteredApplication $application): JsonResponse
    {
        // A sign-up link belongs to the person who asked for it, and is nobody's to list.
        $invitations = fn (): Builder => AccessInvitation::query()->where('application', $application->key)->where('registration', false)
            ->with(['inviter', 'groupsChooser']);
        $names = AccessGroup::query()->pluck('name', 'id');

        return response()->json([
            'pending' => $invitations()->whereNull('accepted_at')->whereNull('revoked_at')->where('expires_at', '>', now())->latest('id')->get()
                ->map(fn (AccessInvitation $invitation): array => [
                    ...$this->invitation($invitation),
                    'expires_at' => $invitation->expires_at->toIso8601String(),
                    'revision' => $invitation->revision('groups'),
                    'group_ids' => $invitation->groupIds(),
                    // Nobody would join them now: they have to be saved again.
                    'groups_lapsed' => $invitation->groupIds() !== [] && ! $this->groups->chooserHolds($invitation, $invitation->groupsChooser),
                ])->values(),
            'accepted' => $invitations()->whereNotNull('accepted_at')->whereNotNull('groups_outcome')
                ->latest('accepted_at')->latest('id')->limit(self::ACCEPTED)->get()
                ->map(fn (AccessInvitation $invitation): array => [
                    ...$this->invitation($invitation),
                    'accepted_at' => $invitation->accepted_at?->toIso8601String(),
                    'groups' => array_map(static fn (array $group): array => [
                        'id' => $group['id'], 'name' => $names->get($group['id']),
                        // Null when they are in it.
                        'reason' => isset(InvitationGroups::REASONS[$group['outcome']]) ? __(InvitationGroups::REASONS[$group['outcome']]) : null,
                    ], $invitation->groups_outcome ?? []),
                ])->values(),
        ])->header('Cache-Control', 'private, no-store');
    }

    public function update(Request $request, RegisteredApplication $application, AccessInvitation $invitation): JsonResponse
    {
        abort_unless($invitation->application === $application->key, 404);
        $input = $request->validate([
            ...InvitationGroups::RULES, 'groups' => ['present', 'array', 'list', 'max:'.InvitationGroups::MAX],
            'revision' => ['required', 'string', 'size:64'],
        ]);
        $actor = $request->user();
        abort_unless($actor instanceof User, 403);
        $this->groups->change($request, $actor, $invitation, array_map(intval(...), $input['groups']), $input['revision']);

        return $this->index($application);
    }

    /** @return array{id: int, email: string, source: 'application'|'code'|'person', inviter: string|null} */
    private function invitation(AccessInvitation $invitation): array
    {
        return [
            'id' => (int) $invitation->getKey(),
            'email' => $invitation->email,
            'source' => match (true) {
                $invitation->requestedByApplication() => 'application',
                $invitation->fromCode() => 'code',
                default => 'person',
            },
            'inviter' => $invitation->inviter?->name,
        ];
    }
}
