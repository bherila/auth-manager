<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\InviteCodes;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\View\View;

/**
 * Where someone enters an invite code (docs/application-access-lists.md, "Invite codes"). Signed
 * in, the code admits them now; otherwise an invitation goes to the address they give.
 */
class InviteCodeController extends Controller
{
    public function __construct(private readonly InviteCodes $codes) {}

    public function show(Request $request): View
    {
        $person = $request->user() instanceof User ? $request->user() : null;
        $code = $request->query('code');
        $code = is_string($code) ? $code : '';
        $link = $this->codes->link($code);
        [$usable, $application] = $link === null ? [null, null] : $this->codes->find($code, redeemer: $person);

        return view('invite-codes.show', [
            'signedIn' => $person !== null,
            'code' => $code,
            // A personal link needs no code typed: it names the application, or says it is over.
            'link' => $link !== null,
            'application' => $usable === null ? null : $application?->name,
        ]);
    }

    /** Come back to a personal link after signing in. */
    public function signIn(Request $request): RedirectResponse
    {
        $code = $request->query('code');
        if (is_string($code) && $this->codes->link($code) !== null) {
            $request->session()->put('url.intended', route('auth-manager.invite-codes.show', ['code' => $code]));
        }

        return redirect()->route('auth-manager.login');
    }

    public function redeem(Request $request): RedirectResponse
    {
        $person = $request->user();
        $input = $request->validate([
            'code' => ['required', 'string', 'max:64'],
            'email' => [$person instanceof User ? 'prohibited' : 'required', 'nullable', 'string', 'email', 'max:255'],
        ]);
        $back = redirect()->route('auth-manager.invite-codes.show', $this->codes->link($input['code']) === null ? [] : ['code' => $input['code']]);

        if ($person instanceof User) {
            $result = $this->codes->redeem($request, $person, $input['code']);

            return $back->with('invite_code_result', [
                'application' => $result['application']->name,
                'launch_url' => $result['application']->launch_url,
                'already' => ! $result['admitted'],
                // A member who redeemed an entitlement code: the application gives what it carries.
                'redeemed' => $result['redeemed'] && ! $result['admitted'],
            ]);
        }

        $application = $this->codes->request($request, $input['code'], (string) $input['email']);

        return $back->with('invite_code_sent', ['application' => $application->name, 'email' => (string) $input['email']]);
    }
}
