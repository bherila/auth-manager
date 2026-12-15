<?php

namespace BWH\AuthManager\Services;

use BWH\AuthManager\Models\AccessGroup;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\RelyingApplications;
use Illuminate\Support\Facades\DB;
use RuntimeException;

/** One complete roster for an operator-pinned application and role group. */
final class WorkspaceRoleRoster
{
    public function __construct(
        private readonly AccessGroupHierarchy $groups,
        private readonly RelyingApplications $applications,
    ) {}

    /** @return list<array{subject:string,name:string}> */
    public function members(int $groupId, string $application, string $owner): array
    {
        return DB::transaction(function () use ($groupId, $application, $owner): array {
            RegisteredApplication::query()->where('key', $application)->where('enabled', true)->sole();
            $actor = User::query()->whereProviderSubject($owner)->sole();
            if ($actor->providerSubject() !== $owner || ! $this->eligible($actor, $application)) {
                throw new RuntimeException('Workspace sponsor unavailable.');
            }
            $ids = $this->groups->withNested([$groupId]);
            $groups = AccessGroup::query()->whereKey($ids)->sharedLock()->get();
            if ($groups->count() !== count($ids) || $groups->contains('auto_join', true)) {
                throw new RuntimeException('A role group is missing or joins people automatically.');
            }
            $members = [];
            foreach (User::query()->whereKey($this->groups->membersOf([$groupId]))->orderBy('id')->get() as $user) {
                if ($user->providerSubject() !== $owner && $this->eligible($user, $application)) {
                    $members[] = ['subject' => $user->providerSubject(), 'name' => (string) $user->name];
                }
            }

            return $members;
        });
    }

    private function eligible(User $user, string $application): bool
    {
        return ! $user->isTestLogin() && $user->canLogin()
            && in_array($application, array_column($this->applications->registeredForSubject((string) $user->getKey()), 'key'), true);
    }
}
