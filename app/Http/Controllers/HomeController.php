<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\Mount;
use BWH\AuthManager\Support\RelyingApplications;
use Illuminate\Contracts\View\View;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

final class HomeController
{
    public function __invoke(Request $request, RelyingApplications $applications): View|RedirectResponse
    {
        $user = $request->user();
        $key = config('application-registry.default_application');

        if ($request->routeIs('auth-manager.home')
            && $user instanceof User && $user->canLogin() && ! $user->hasRole('admin')) {
            if (is_string($key) && $key !== '') {
                // Reuse launch discovery so the default never supplies a grant or bypasses
                // disabled applications, revoked clients or static-client eligibility.
                foreach ($applications->registeredForSubject((string) $user->getKey()) as $application) {
                    if ($application['key'] === $key) {
                        return redirect()->away($application['url']);
                    }
                }
            }

            // Embedded, a member who signed in at the mount goes back to the host, which
            // starts its own sign-in there; the redirect grants nothing by itself.
            if (($home = Mount::hostHome()) !== null) {
                return redirect()->to($home);
            }
        }

        return view('welcome', [
            'applications' => $user instanceof User && $user->canLogin()
                ? $applications->launcherForSubject((string) $user->getKey())
                : [],
        ]);
    }
}
