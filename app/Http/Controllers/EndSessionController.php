<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Impersonation\Impersonations;
use BWH\AuthManager\Support\WebDestination;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;

/**
 * Sign out of the provider, then return to the application that asked.
 *
 * Without this, signing out of a relying application ends only that application's session.
 * The next protected page sends the person back here, this service still recognises them,
 * and they are returned signed in — which reads as a broken sign-out rather than as single
 * sign-on working. Ending the session here is what makes signing out mean something.
 *
 * Reached by a normal top-level navigation, as RP-initiated logout is everywhere: the point
 * is to destroy a cookie this service owns, which only a request carrying that cookie can
 * do. The consequence is that a third party can force a sign-out; that is an annoyance, not
 * a disclosure, and it is the accepted trade in the OpenID Connect design this follows.
 */
class EndSessionController extends Controller
{
    public function __invoke(Request $request): RedirectResponse
    {
        // "Stop viewing as" (docs/impersonation.md): the application ended its impersonated
        // session. End the impersonation; the actor's own session here is left as it was.
        if ($request->query->has(Impersonations::PARAMETER)) {
            return $this->endImpersonation($request);
        }

        // Resolve the destination *before* logging out. `session()->invalidate()` throws away
        // the request's session, and reading query parameters afterwards is fine, but doing
        // the validation first keeps an invalid destination from ever being a redirect target.
        $destination = $this->validatedDestination(
            clientId: $request->query('client_id'),
            requested: $request->query('post_logout_redirect_uri'),
        );

        if (Auth::check()) {
            Auth::logout();
        }

        $request->session()->invalidate();
        $request->session()->regenerateToken();
        FederatedSignIn::afterLogout($request);

        return redirect()->away($destination);
    }

    /**
     * Ending an impersonation is always safe to allow, so it needs no proof beyond its opaque id.
     * The actor lands where the application asked, if that is one of its registered origins, and
     * otherwise back on the target's page in the directory.
     */
    private function endImpersonation(Request $request): RedirectResponse
    {
        $id = $request->query(Impersonations::PARAMETER);
        $ended = is_string($id) ? app(Impersonations::class)->endFromApplication($request, $id) : null;
        $target = $ended === null ? null : User::query()->find($ended->target_id);
        $fallback = $target instanceof User
            ? route('auth-manager.admin.users', ['subject' => $target->providerSubject()])
            : route('auth-manager.home');

        return redirect()->away($this->validatedDestination(
            clientId: $request->query('client_id'),
            requested: $request->query('post_logout_redirect_uri'),
            fallback: $fallback,
        ))->header('Cache-Control', 'private, no-store');
    }

    /**
     * Where to send the person after signing out.
     *
     * An unvalidated `post_logout_redirect_uri` is an open redirect on a domain people are
     * trained to trust with a password, so a destination is only honoured when it shares an
     * origin with a redirect URI the named client already registered. Anything else falls
     * back to this service's own home page rather than failing — a person who has just been
     * signed out should land somewhere, not on an error.
     *
     * The address is read once, the way a browser reads it ({@see WebDestination}), and the
     * redirect goes to that reading, never to the string that arrived. A client that registered
     * itself names no destination: anyone can create one, so its redirect URIs say nothing about
     * where this service's visitors should be sent.
     */
    private function validatedDestination(mixed $clientId, mixed $requested, ?string $fallback = null): string
    {
        $fallback ??= route('auth-manager.home');
        $destination = WebDestination::parse($requested);

        if (! is_string($clientId) || $clientId === '' || $destination === null) {
            return $fallback;
        }

        $client = DB::table('oauth_clients')->where('id', $clientId)->where('revoked', false)->first();

        if ($client === null || $this->registeredItself($client)) {
            return $fallback;
        }

        $registered = json_decode((string) ($client->redirect_uris ?? ''), true);

        if (! is_array($registered)) {
            return $fallback;
        }

        foreach ($registered as $uri) {
            if ($destination->sameOriginAs(WebDestination::parse($uri))) {
                return $destination->url();
            }
        }

        return $fallback;
    }

    private function registeredItself(object $client): bool
    {
        $column = config('bherila-auth.oauth_server.dynamic_clients.registered_at_column', 'dynamically_registered_at');

        // Without the marker column there is no telling the two kinds apart, so none is trusted.
        return ! is_string($column) || $column === '' || ! property_exists($client, $column) || $client->{$column} !== null;
    }
}
