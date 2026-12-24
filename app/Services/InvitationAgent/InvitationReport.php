<?php

namespace BWH\AuthManager\Services\InvitationAgent;

use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\ApplicationAdmission;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;

final class InvitationReport
{
    public function read(RegisteredApplication $application): array
    {
        $admissions = ApplicationAdmission::query()->where('registered_application_id', $application->getKey())
            ->orderBy('id')->limit(5001)->get();
        abort_if($admissions->count() > 5000, 422, __('This directory is too large for the interactive tree.'));
        $ids = $admissions->pluck('subject')->merge($admissions->pluck('invited_by'))->filter()->unique();
        $people = User::query()->whereIntegerInRaw('id', $ids->all())->orderBy('id')->get(['id', 'name']);
        $byId = $people->keyBy('id');
        $first = $admissions->keyBy('subject');
        $members = $people->map(static function (User $user) use ($byId, $first): array {
            $entry = $first->get($user->getKey());

            return [
                'id' => $user->getKey(),
                'label' => (string) $user->name,
                'parent' => $byId->get($entry?->invited_by)?->getKey(),
                'source' => $entry?->source,
                'admitted' => $entry?->admitted_at->toDateString(),
            ];
        });
        $history = AccessInvitation::query()->where('application', $application->key)
            ->where('registration', false)->latest('id')->limit(50)->get()
            ->map(static fn (AccessInvitation $row): array => [
                'id' => $row->getKey(), 'status' => $row->status(), 'sent' => $row->created_at?->toDateString(),
            ]);

        return compact('members', 'history');
    }
}
