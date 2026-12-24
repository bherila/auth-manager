<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApplicationSignUp;
use BWH\AuthManager\Support\ServiceName;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\View\View;

/**
 * The provider's sign-up page for one application (docs/application-registration.md, "Sign-up
 * page"). An application that takes sign-ups sends people here rather than collecting a password
 * itself. Every application that does not answers the same 404.
 */
class SignUpController extends Controller
{
    public function __construct(private readonly ApplicationSignUp $signUp) {}

    public function show(Request $request, string $application): View|Response
    {
        $registration = $this->signUp->application($application);
        if ($registration === null) {
            return $this->unavailable();
        }
        $person = $this->current($request);

        return view('sign-up.show', [
            'application' => $registration,
            'signedIn' => $person,
            'joined' => $person !== null && $this->signUp->joined($person, $registration),
            'showsServiceName' => ServiceName::isShownFor($registration->name),
            'launchUrl' => $this->launchUrl($registration),
        ]);
    }

    public function store(Request $request, string $application): RedirectResponse|Response
    {
        $registration = $this->signUp->application($application);
        if ($registration === null) {
            return $this->unavailable();
        }
        $back = redirect()->route('auth-manager.sign-up.show', ['application' => $registration->key]);
        $person = $this->current($request);
        if ($request->user() !== null && $person === null) {
            // Signed in, but not with this account's current credentials: sign in again first.
            return redirect()->route('auth-manager.login');
        }

        if ($person !== null) {
            return $this->signUp->join($request, $person, $registration)
                ? $back
                : $back->with('sign_up_error', __("This account can't sign up for :application. Contact the people who manage it.", ['application' => $registration->name]));
        }

        $input = $request->validate(['email' => ['required', 'string', 'email', 'max:255']]);

        return $this->signUp->request($request, $registration, (string) $input['email'])
            ? $back->with('sign_up_sent', (string) $input['email'])
            : $back->withInput()->with('sign_up_error', __('The email could not be sent. Try again later.'));
    }

    /** Come back to the sign-up page after signing in. */
    public function signIn(Request $request, string $application): RedirectResponse|Response
    {
        $registration = $this->signUp->application($application);
        if ($registration === null) {
            return $this->unavailable();
        }
        $request->session()->put('url.intended', route('auth-manager.sign-up.show', ['application' => $registration->key]));

        return redirect()->route('auth-manager.login');
    }

    /** The signed-in account, while its session holds its current credentials. */
    private function current(Request $request): ?User
    {
        $user = $request->user();

        return $user instanceof User && $request->hasSession()
            && $request->session()->get(EnsureCredentialVersion::SESSION_KEY) === (int) $user->credential_version
            ? $user : null;
    }

    private function launchUrl(RegisteredApplication $application): ?string
    {
        return is_string($application->launch_url) && str_starts_with($application->launch_url, 'https://') ? $application->launch_url : null;
    }

    private function unavailable(): Response
    {
        return response()->view('sign-up.unavailable', [], 404);
    }
}
