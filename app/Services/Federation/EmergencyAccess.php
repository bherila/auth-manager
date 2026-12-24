<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\AuthManager\Models\EmergencyAccessDesignation;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

/**
 * Designating and removing emergency-access administrators (docs/federation.md, "Emergency
 * access"). Both need recent authentication, as a change of provider-administrator authority does,
 * and both are audited.
 */
final class EmergencyAccess
{
    public function __construct(
        private readonly ProviderAdministrators $administrators,
        private readonly EmergencyAccessGuard $guard,
        private readonly FederationAudit $audit,
    ) {}

    public function designate(Request $request, User $actor, User $target): User
    {
        return DB::transaction(function () use ($request, $actor, $target): User {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request, recent: true);
            $locked = $this->administrators->target($users, $target);
            if ($this->guard->isDesignated($locked)) {
                return $locked;
            }
            if (! EmergencyAccessGuard::eligible($locked)) {
                throw ValidationException::withMessages(['user' => __('Only an active provider administrator who is not a test login can be designated for emergency access.')]);
            }
            if (LinkedIdentity::query()->active()->where('user_id', $locked->getKey())->exists()) {
                throw ValidationException::withMessages(['user' => __('An emergency-access administrator stays local-only. Unlink this account\'s upstream identities first.')]);
            }
            EmergencyAccessDesignation::query()->create([
                'user_id' => $locked->getKey(),
                'designated_by' => $actor->getKey(),
                'designated_at' => now(),
            ]);
            $this->audit->emergencyAccess($request, $actor, $locked, true);

            return $locked;
        }, 3);
    }

    public function remove(Request $request, User $actor, User $target): User
    {
        return DB::transaction(function () use ($request, $actor, $target): User {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request, recent: true);
            $locked = $this->administrators->target($users, $target);
            if (! $this->guard->isDesignated($locked)) {
                return $locked;
            }
            $this->guard->preserve($users, $locked, 'removed');
            EmergencyAccessDesignation::query()->where('user_id', $locked->getKey())->delete();
            $this->audit->emergencyAccess($request, $actor, $locked, false);

            return $locked;
        }, 3);
    }
}
