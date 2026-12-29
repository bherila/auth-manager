<?php

namespace BWH\AuthManager\Support;

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ManagedSignIns;
use BWH\AuthManager\Services\Mail\MailAttention;
use Illuminate\Http\Request;

/**
 * The navigation every signed-in provider page shares: a top bar with the application
 * switcher and the account, and a sidebar of the provider's own pages (docs/navigation.md).
 * People, Applications and Activity appear only for provider administrators; the pages still authorize
 * themselves, so the sidebar is a convenience, never a gate.
 */
final class ProviderNavigation
{
    public function __construct(private readonly RelyingApplications $applications, private readonly ReturnApplication $returnApplication, private readonly MailAttention $mailAttention) {}

    /**
     * Null for a guest or an account that cannot sign in: those pages keep their plain layout.
     *
     * @return array{
     *     user: array{name: string, email: string},
     *     sections: list<array{label: string, items: list<array{id: string, label: string, href: string, icon: string, active: bool, count?: int|null}>}>,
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
            $this->item($request, 'home', __('Your applications'), 'auth-manager.applications', 'layout-grid', ['auth-manager.applications', 'auth-manager.home']),
            $this->item($request, 'account', __('Account and security'), 'auth-manager.settings.account', 'circle-user', ['auth-manager.settings.*', 'auth-manager.api-tokens.*', 'auth-manager.agents.connections']),
        ];
        if ((config('delegated-access.enabled') && config('application-registry.launch_enabled')) || app(ManagedSignIns::class)->applications($user)->isNotEmpty()) {
            $you[] = $this->item($request, 'application-access', __('Application access'), 'auth-manager.applications.manage', 'key-round', ['auth-manager.applications.manage', 'auth-manager.applications.access*']);
        }
        $sections = [['label' => __('You'), 'items' => $you]];

        if ($user->hasRole('admin')) {
            $groups = $request->routeIs('auth-manager.admin.users') && $request->query('tab') === 'groups';
            $sections[] = ['label' => __('People'), 'items' => [
                [...$this->item($request, 'people', __('People'), 'auth-manager.admin.users', 'users', ['auth-manager.admin.users']), 'active' => $request->routeIs('auth-manager.admin.users') && ! $groups],
                [...$this->item($request, 'groups', __('Groups'), 'auth-manager.admin.users', 'users-round', []), 'href' => route('auth-manager.admin.users', ['tab' => 'groups']), 'active' => $groups],
            ]];
            $sections[] = ['label' => __('Applications'), 'items' => [
                $this->item($request, 'applications', __('Applications'), 'auth-manager.admin.applications', 'app-window', ['auth-manager.admin.applications']),
                $this->item($request, 'api-clients', __('API clients'), 'auth-manager.admin.api-clients', 'plug', ['auth-manager.admin.api-clients*', 'auth-manager.admin.users.api-access']),
                $this->item($request, 'federation', __('Federation'), 'auth-manager.admin.federation', 'share-2', ['auth-manager.admin.federation']),
            ]];
            $sections[] = ['label' => __('Activity'), 'items' => [
                $this->item($request, 'audit-log', __('Audit log'), 'auth-manager.admin.audit-log', 'scroll-text', ['auth-manager.admin.audit-log']),
                $this->item($request, 'identity-lifecycle', __('Identity lifecycle'), 'auth-manager.admin.identity-lifecycle', 'rotate-ccw-clock', ['auth-manager.admin.identity-lifecycle']),
                [...$this->item($request, 'mail-delivery', __('Mail delivery'), 'auth-manager.admin.mail-delivery', 'mail', ['auth-manager.admin.mail-delivery']), 'count' => $this->bouncedMail()],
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

    /** Null when it cannot be counted, so a fault in the mail tables never takes an unrelated page down. */
    private function bouncedMail(): ?int
    {
        return rescue(fn (): int => $this->mailAttention->count());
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
