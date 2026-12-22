<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\AgentAccess;
use BWH\AuthManager\Services\ApiAuthorization\ApiClients;
use BWH\AuthManager\Services\ApiAuthorization\ClientFingerprint;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Support\FreshSignIn;
use Closure;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

/**
 * API clients and people's API access, for provider administrators (docs/agent-pilot.md,
 * "Administration"). The pages answer while agent connections are switched off too, because
 * connections made before resume when they are switched on again.
 */
final class ApiClientAdminController extends Controller
{
    public function __construct(private readonly ApiClients $clients, private readonly ProviderAdministrators $administrators) {}

    public function index(): Response
    {
        $remaining = $this->clients->fingerprintOlder();

        return $this->page('admin.api-clients', [
            'groups' => $this->clients->groups(), 'remaining' => $remaining,
            'denied' => count(ClientFingerprint::denylist()), 'ignored' => ClientFingerprint::ignoredEntries(),
        ]);
    }

    public function show(Request $request, string $fingerprint): Response
    {
        $client = $this->clients->find($fingerprint);
        abort_unless($client !== null, 404);

        return $this->page('admin.api-client', [
            'client' => $client, 'people' => $this->clients->people($fingerprint), ...$this->recent($request),
        ]);
    }

    public function revoke(Request $request, string $fingerprint): RedirectResponse
    {
        return $this->change($request, route('auth-manager.admin.api-clients.show', $fingerprint, absolute: false), true,
            function (User $actor) use ($request, $fingerprint): string {
                $revoked = $this->clients->revokeFingerprint($request, $actor, $fingerprint);

                return "Registrations deleted: {$revoked['registrations']}. Connections ended: {$revoked['connections']}. People affected: {$revoked['people']}.";
            }, route('auth-manager.admin.api-clients', absolute: false));
    }

    public function person(Request $request, User $user): Response
    {
        return $this->page('admin.api-access', [
            'person' => $user, 'connections' => $this->clients->connections($user), 'tokens' => $this->clients->personalTokens($user),
            'apiNames' => array_map(static fn (array $api): string => $api['name'], config('auth-manager.api_catalog.apis') ?? []),
            ...$this->recent($request),
        ]);
    }

    public function revokeConnection(Request $request, User $user, string $id): RedirectResponse
    {
        return $this->change($request, $this->personPage($user), false,
            fn (User $actor): string => $this->clients->revokeConnection($request, $actor, $user, $id)
                ? 'The connection was revoked.' : 'That connection had already ended.');
    }

    public function revokeToken(Request $request, User $user, string $id): RedirectResponse
    {
        return $this->change($request, $this->personPage($user), false,
            fn (User $actor): string => $this->clients->revokeToken($request, $actor, $user, $id)
                ? 'The token was revoked.' : 'That token had already been revoked or expired.');
    }

    public function revokePerson(Request $request, User $user): RedirectResponse
    {
        return $this->change($request, $this->personPage($user), true, function (User $actor) use ($request, $user): string {
            $revoked = $this->clients->revokePerson($request, $actor, $user);

            return "Connections ended: {$revoked['connections']}. Personal tokens revoked: {$revoked['personal']}.";
        });
    }

    /**
     * Make a change that needs a recent sign-in and, where it is broad, a ticked box. Without
     * either, go to sign in again or back to the page. The service checks the sign-in itself too.
     *
     * @param  Closure(User): string  $change  returns what to tell the administrator
     */
    private function change(Request $request, string $page, bool $confirm, Closure $change, ?string $done = null): RedirectResponse
    {
        /** @var User $actor */
        $actor = $request->user();
        if ($this->administrators->freshUntil($request, $actor) === null) {
            return redirect()->to($this->signInAgain($page), 303);
        }
        if ($confirm && $request->post('confirm') !== '1') {
            return redirect()->to($page, 303)->withErrors(['confirm' => 'Tick the box to confirm.']);
        }

        return redirect()->to($done ?? $page, 303)->with('status', $change($actor));
    }

    /** @return array{recent: bool, signInAgain: string, upstream: string|null} */
    private function recent(Request $request): array
    {
        /** @var User $actor */
        $actor = $request->user();

        return [
            'recent' => $this->administrators->freshUntil($request, $actor) !== null,
            'signInAgain' => $this->signInAgain($request->getRequestUri()),
            'upstream' => app(FederationPolicy::class)->required($actor)?->provider?->display_name,
        ];
    }

    private function signInAgain(string $return): string
    {
        return route('auth-manager.sign-in-again', ['purpose' => FreshSignIn::ADMIN, 'return' => $return], absolute: false);
    }

    private function personPage(User $user): string
    {
        return route('auth-manager.admin.users.api-access', $user, absolute: false);
    }

    /** @param  array<string, mixed>  $data */
    private function page(string $view, array $data): Response
    {
        return response()->view($view, [...$data, 'enabled' => AgentAccess::enabled()])->header('Cache-Control', 'private, no-store');
    }
}
