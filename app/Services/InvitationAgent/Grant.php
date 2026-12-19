<?php

namespace BWH\AuthManager\Services\InvitationAgent;

use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\Mount;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;

/** One read-only connection per administrator and registered application. */
final class Grant
{
    private function key(int $actor, int $application): string
    {
        return 'provider:invitations:'.Mount::prefix().":$actor:$application";
    }

    public function issue(User $admin, RegisteredApplication $application): string
    {
        abort_unless($admin->canLogin() && $admin->hasRole('admin') && $application->enabled, 403);
        $token = $admin->id.'.'.$application->id.'.'.Str::random(64);
        abort_unless(Cache::put($this->key($admin->id, $application->id), [
            'digest' => hash('sha256', $token),
            'version' => (int) $admin->credential_version,
            'application' => $application->key,
            'expires' => now()->addMinutes(10)->timestamp,
        ], 600), 503);

        return $token;
    }

    public function revoke(User $actor, RegisteredApplication $application): void
    {
        Cache::forget($this->key($actor->id, $application->id));
        abort_if(Cache::has($this->key($actor->id, $application->id)), 503);
    }

    public function application(#[\SensitiveParameter] ?string $token): RegisteredApplication
    {
        abort_unless(is_string($token) && preg_match('/\A([1-9][0-9]{0,17})\.([1-9][0-9]{0,17})\.[A-Za-z0-9]{64}\z/', $token, $parts), 401);
        $grant = Cache::get($this->key((int) $parts[1], (int) $parts[2]));
        abort_unless($grant && $grant['expires'] > now()->timestamp && hash_equals($grant['digest'], hash('sha256', $token)), 401);
        $actor = User::find($parts[1]);
        $application = RegisteredApplication::find($parts[2]);
        abort_unless($actor && $actor->canLogin() && $actor->hasRole('admin') && $grant['version'] === (int) $actor->credential_version
            && $application && $application->enabled && $grant['application'] === $application->key, 401);

        return $application;
    }
}
