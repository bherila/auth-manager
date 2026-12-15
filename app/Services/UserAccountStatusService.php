<?php

namespace BWH\AuthManager\Services;

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\FederationPolicy;

class UserAccountStatusService
{
    public function credentialVersionIfActive(string $subject): ?int
    {
        $user = User::query()->find($subject);

        return $user instanceof User && $user->canLogin() && app(FederationPolicy::class)->current($user)
            ? (int) $user->credential_version
            : null;
    }
}
