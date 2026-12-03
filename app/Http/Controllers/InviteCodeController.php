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
        return view('invite-codes.show', [
            'signedIn' => $request->user() instanceof User,
            'code' => (string) $request->query('code', ''),
        ]);
    }

    public function redeem(Request $request): RedirectResponse
    {
        $person = $request->user();
        $input = $request->validate([
            'code' => ['required', 'string', 'max:64'],
            'email' => [$person instanceof User ? 'prohibited' : 'required', 'nullable', 'string', 'email', 'max:255'],
        ]);
        $back = redirect()->route('auth-manager.invite-codes.show');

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
