<?php

namespace BWH\AuthManager\Http\Middleware;

use BWH\Auth\OAuth\DelegatedAccess\DelegatedAccessException;
use BWH\AuthManager\Http\Controllers\ApplicationAccessController;
use BWH\AuthManager\Services\DelegatedAccess\DelegatedAccessTransport;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use Closure;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class ApplicationAccessResponse
{
    public function handle(Request $request, Closure $next): Response
    {
        abort_if(app(FederationPolicy::class)->websiteOnly($request), 403);

        $response = $next($request);
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }

    /** Back to the application's access page, showing the same person and searches, with why nothing came of the form. */
    public static function refused(Request $request, string $message): RedirectResponse
    {
        if ($request->routeIs('auth-manager.applications.access.sign-in.*')) {
            return redirect()->route('auth-manager.applications.access.sign-in', $request->route('application'))->withErrors(['access' => $message]);
        }

        $subject = $request->input('subject');

        return redirect()->route('auth-manager.applications.access', array_filter([
            'application' => $request->route('application'),
            'subject' => is_string($subject) && $subject !== '' ? $subject : null,
            ...ApplicationAccessController::keptSearches($request),
        ]))->with('access_failure', $message);
    }

    public static function failure(DelegatedAccessException $exception, Request $request): Response
    {
        $message = match ($exception->outcome) {
            'unknown_outcome' => __('The application did not confirm the result. The change may have completed. Reload current access before attempting another change.'),
            // The receipt was asked for once and holds no outcome yet. Never retried for you.
            DelegatedAccessTransport::STILL_UNKNOWN => __('The application did not confirm the result, and its record of this change does not show an outcome yet. The change may still complete. Reload current access before attempting another change.'),
            'revision_conflict' => __('Access changed since you opened this form. Reload current access before editing again.'),
            'recent_confirmation_required' => __('Changing application access needs a recent sign-in. Sign in again to continue.'),
            'not_authenticated' => __('Your authenticated session is no longer current. Sign in again.'),
            'not_authorized' => __('The application has not authorized this account to manage the requested access.'),
            'invalid_request' => __('The application could not accept these access changes. Reload current access and review the supported controls.'),
            default => __('Application access is unavailable. Try again later; saved results are not being shown as current.'),
        };

        // A failed write must land on a GET page. Rendering it at the POST-only update
        // URL invites a refresh, which resubmits the write; when the first outcome is
        // unknown, that second write is exactly the retry the contract forbids.
        if ($request->routeIs('auth-manager.applications.access.update', 'auth-manager.applications.access.remove', 'auth-manager.applications.access.provision', 'auth-manager.applications.access.invitations.*')) {
            return self::refused($request, $message);
        }

        return response()->view('applications.access-error', [
            'message' => $message, 'application' => $request->route('application'),
        ], $exception->status, ['Cache-Control' => 'private, no-store']);
    }
}
