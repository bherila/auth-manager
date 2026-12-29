<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Services\AccessLists\AccessListAdministration;
use BWH\AuthManager\Services\AccessLists\ManagedSignIns;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Support\FreshSignIn;
use Illuminate\Contracts\View\View;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

final class ManagedSignInController extends Controller
{
    private const PREVIEW = 'sign_in_access_preview';

    public function __construct(private ManagedSignIns $policy, private AccessListAdministration $changes) {}

    public function index(Request $request, string $application): View
    {
        $actor = $request->user();
        $app = $this->policy->application($actor, $application);
        $recent = RequireRecentPasskeyAuthentication::applicationAccessUntil($request, $actor) !== null;

        return view('applications.sign-in', [
            'application' => $app,
            'signInAgain' => $recent ? null : [
                'href' => route('auth-manager.sign-in-again', ['purpose' => FreshSignIn::APP_ACCESS, 'return' => $request->getRequestUri()], absolute: false),
                'upstream' => app(FederationPolicy::class)->required($actor)?->provider?->display_name,
            ],
            ...($recent ? $this->policy->page($actor, $app) : []),
        ]);
    }

    public function preview(Request $request, string $application): View|RedirectResponse
    {
        $actor = $request->user();
        $app = $this->policy->application($actor, $application);
        $request->session()->forget(self::PREVIEW);
        $input = $request->validate([
            'email' => ['sometimes', 'required', 'string', 'max:254', 'email'],
            'group_id' => ['sometimes', 'required', 'integer', 'min:1', 'max:'.PHP_INT_MAX],
            'entry_id' => ['sometimes', 'required', 'integer', 'min:1', 'max:'.PHP_INT_MAX],
        ]);
        abort_unless(count($input) === 1 && array_diff(array_keys($request->all()), ['email', 'group_id', 'entry_id', '_token']) === [], 422);
        foreach (['group_id', 'entry_id'] as $field) {
            if (isset($input[$field])) {
                $input[$field] = (int) $input[$field];
            }
        }
        try {
            $plan = $this->changes->manageSignIn($request, $actor, $application, $input);
        } catch (HttpExceptionInterface $e) {
            if ($e->getStatusCode() !== 404) {
                throw $e;
            }

            return redirect()->route('auth-manager.applications.access.sign-in', $application)
                ->withErrors(['access' => __('This entry is unavailable. Check the address or ask an administrator.')]);
        }

        $token = Str::random(48);
        $request->session()->put(self::PREVIEW, [
            'token' => $token, 'actor' => $actor->id, 'app' => $application, 'expires' => now()->addMinutes(5)->timestamp,
            'input' => $input, 'revision' => $plan['revision'],
        ]);

        return view('applications.sign-in', ['application' => $app, 'plan' => $plan, 'token' => $token, 'remove' => isset($input['entry_id'])]);
    }

    public function apply(Request $request, string $application): RedirectResponse
    {
        $actor = $request->user();
        $preview = $request->session()->pull(self::PREVIEW);
        abort_unless(is_array($preview) && $preview['actor'] === $actor->id && $preview['app'] === $application
            && is_string($request->input('confirmation')) && hash_equals($preview['token'], $request->input('confirmation'))
            && $preview['expires'] > now()->timestamp && array_diff(array_keys($request->all()), ['_token', 'confirmation']) === [], 409);

        $plan = $this->changes->manageSignIn($request, $actor, $application, $preview['input'], $preview['revision']);

        return redirect()->route('auth-manager.applications.access.sign-in', $application)
            ->with('sign_in_saved', $plan['label'].' · '.$plan['impact']);
    }
}
