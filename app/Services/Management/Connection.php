<?php

namespace BWH\AuthManager\Services\Management;

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Support\DelegatedAccessApplications;
use BWH\AuthManager\Support\DelegatedAccessPermissions;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;

/** A separate, short-lived capability to propose, never to approve. */
final class Connection
{
    public function actor(Request $request): User
    {
        abort_unless(config('auth-manager.management_agent') === true, 404);
        $user = $request->user();
        abort_unless($user instanceof User && $user->canLogin() && ! $user->isTestLogin()
            && ! app(FederationPolicy::class)->websiteOnly($request), 403);

        return $user;
    }

    private function key(int $id): string
    {
        return 'management:connection:'.hash('sha256', config('auth-manager.issuer').'|'.$id);
    }

    public function issue(User $actor, ?string $application): string
    {
        $this->catalog($actor, $application);
        $token = $actor->id.'.'.Str::random(64);
        abort_unless(Cache::put($this->key($actor->id), ['version' => (int) $actor->credential_version, 'application' => $application,
            'digest' => hash('sha256', $token), 'expires' => now()->addMinutes(10)->timestamp], 600), 503);

        return $token;
    }

    public function revoke(User $actor): void
    {
        $key = $this->key($actor->id);
        Cache::forget($key);
        abort_if(Cache::has($key), 503);
    }

    public function authenticate(#[\SensitiveParameter] ?string $token): array
    {
        abort_unless(config('auth-manager.management_agent') === true, 404);
        abort_unless(is_string($token) && preg_match('/\A([1-9][0-9]{0,17})\.[A-Za-z0-9]{64}\z/', $token, $parts), 401);
        $actor = User::find($parts[1]);
        abort_unless($actor, 401);
        $grant = $this->current($actor);
        abort_unless(hash_equals($grant['digest'], hash('sha256', $token)), 401);

        return [$actor, $grant];
    }

    public function current(User $actor): array
    {
        $grant = Cache::get($this->key($actor->id));
        abort_unless($actor->canLogin() && ! $actor->isTestLogin() && is_array($grant)
            && $grant['version'] === (int) $actor->credential_version && $grant['expires'] > now()->timestamp, 401);
        $this->catalog($actor, $grant['application']);

        return $grant;
    }

    public function catalog(User $actor, ?string $application): array
    {
        if ($application === null) {
            abort_unless($actor->hasRole('admin'), 403);
            $catalog = Configuration::CATALOG;
            if (! config('auth-manager.federation.enabled')) {
                unset($catalog['federation.setup']);
            }

            return $catalog;
        }
        $permissions = app(DelegatedAccessPermissions::class);
        abort_unless($permissions->invitationsEnabled() && $permissions->canInvite($actor, $application)
            && app(DelegatedAccessApplications::class)->find($application) !== null, 403);
        $catalog = ['invitation.revoke' => 'Revoke your pending invitation. {id: integer}'];
        if ($permissions->writesEnabled($application)) {
            $catalog['invitation.send'] = 'Invite by email. {email,application_admin?: boolean (omit only for workspace-only applications),workspaces?: [{id,role}]}';
            $catalog['invitation.resend'] = 'Replace the link and resend your pending invitation. {id: integer}';
        }

        return $catalog;
    }
}
