<?php

namespace BWH\AuthManager\Support;

use BWH\AuthManager\Models\User;
use Illuminate\Http\Request;

/**
 * The navigation every signed-in provider page shares: a top bar with the application
 * switcher and the account, and a sidebar of the provider's own pages (docs/navigation.md).
 * Administration appears only for provider administrators; the pages still authorize
 * themselves, so the sidebar is a convenience, never a gate.
 */
final class ProviderNavigation
{
    public function __construct(private readonly RelyingApplications $applications, private readonly ReturnApplication $returnApplication) {}

    /**
     * Null for a guest or an account that cannot sign in: those pages keep their plain layout.
     *
     * @return array{
     *     user: array{name: string, email: string},
     *     sections: list<array{label: string, items: list<array{id: string, label: string, href: string, icon: string, active: bool}>}>,
     *     back: array{name: string, url: string}|null,
     *     switcher: array{providerUrl: string, applications: list<array{key: string, name: string, url: string}>, launcherPath: string, accountPath: string},
     *     icons: array<string, string>,
     *     logout: string
     * }|null
     */
    public function for(Request $request): ?array
    {
        $user = $request->user();
        if (! $user instanceof User || ! $user->canLogin()) {
            return null;
        }

        $you = [
            $this->item($request, 'home', 'Your applications', 'auth-manager.applications', 'grid', ['auth-manager.applications', 'auth-manager.home']),
            $this->item($request, 'account', 'Account and security', 'auth-manager.settings.account', 'user', ['auth-manager.settings.*', 'auth-manager.api-tokens.*', 'auth-manager.agents.connections']),
        ];
        if (config('delegated-access.enabled') && config('application-registry.launch_enabled')) {
            $you[] = $this->item($request, 'application-access', 'Application access', 'auth-manager.applications.manage', 'key', ['auth-manager.applications.manage', 'auth-manager.applications.access*']);
        }
        $sections = [['label' => 'You', 'items' => $you]];

        if ($user->hasRole('admin')) {
            $groups = $request->routeIs('auth-manager.admin.users') && $request->query('tab') === 'groups';
            $sections[] = ['label' => 'Administration', 'items' => [
                [...$this->item($request, 'people', 'People', 'auth-manager.admin.users', 'users', ['auth-manager.admin.users']), 'active' => $request->routeIs('auth-manager.admin.users') && ! $groups],
                [...$this->item($request, 'groups', 'Groups', 'auth-manager.admin.users', 'group', []), 'href' => route('auth-manager.admin.users', ['tab' => 'groups']), 'active' => $groups],
                $this->item($request, 'applications', 'Applications', 'auth-manager.admin.applications', 'app', ['auth-manager.admin.applications']),
                $this->item($request, 'api-clients', 'API clients', 'auth-manager.admin.api-clients', 'app', ['auth-manager.admin.api-clients*', 'auth-manager.admin.users.api-access']),
                $this->item($request, 'federation', 'Federation', 'auth-manager.admin.federation', 'key', ['auth-manager.admin.federation']),
                $this->item($request, 'audit-log', 'Audit log', 'auth-manager.admin.audit-log', 'log', ['auth-manager.admin.audit-log']),
                $this->item($request, 'identity-lifecycle', 'Identity lifecycle', 'auth-manager.admin.identity-lifecycle', 'clock', ['auth-manager.admin.identity-lifecycle']),
                $this->item($request, 'mail-delivery', 'Mail delivery', 'auth-manager.admin.mail-delivery', 'mail', ['auth-manager.admin.mail-delivery']),
            ]];
        }

        $applications = $this->applications->launcherForSubject((string) $user->getKey());

        return [
            'user' => ['name' => (string) $user->name, 'email' => (string) $user->email],
            'sections' => $sections,
            'back' => $this->returnApplication->for($request, array_map(static fn (array $application): array => [
                'key' => $application['key'], 'name' => $application['name'], 'url' => $application['url'],
            ], $applications)),
            'switcher' => [
                'providerUrl' => url(Mount::path('/')),
                'applications' => array_map(static fn (array $application): array => [
                    'key' => $application['key'], 'name' => $application['name'], 'url' => $application['url'],
                ], $applications),
                'launcherPath' => '/applications',
                'accountPath' => '/settings',
            ],
            // Only https artwork: the switcher renders these as images on every page.
            'icons' => collect($applications)
                ->filter(static fn (array $application): bool => is_string($application['icon'] ?? null) && str_starts_with($application['icon'], 'https://'))
                ->mapWithKeys(static fn (array $application): array => [$application['key'] => $application['icon']])
                ->all(),
            'logout' => route('auth-manager.logout'),
        ];
    }

    /**
     * @param  list<string>  $patterns
     * @return array{id: string, label: string, href: string, icon: string, active: bool}
     */
    private function item(Request $request, string $id, string $label, string $route, string $icon, array $patterns): array
    {
        return [
            'id' => $id,
            'label' => $label,
            'href' => route($route),
            'icon' => $icon,
            'active' => $patterns !== [] && $request->routeIs(...$patterns),
        ];
    }
}
