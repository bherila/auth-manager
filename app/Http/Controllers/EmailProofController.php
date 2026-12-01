<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Services\EmailProof;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

/**
 * The confirmation link mailed to an account's address, for its recipient: signed in or not.
 *
 * Opening the link shows a button rather than proving the address at once, so a mail scanner
 * that fetches every link in a message proves nothing. Pressing it proves the address the link
 * was mailed to, while the account still has it.
 */
final class EmailProofController extends Controller
{
    public function __construct(private readonly EmailProof $proof) {}

    public function show(Request $request, string $user): Response
    {
        $account = $this->proof->accountForLink($request, $user);
        if ($account === null) {
            return response()->view('email-proof.show', ['state' => 'invalid'], 403);
        }

        return response()->view('email-proof.show', [
            'state' => $account->email_verified_at === null ? 'pending' : 'confirmed',
            // Relative, so the form posts back to exactly the signed path and query it was opened with.
            'action' => $request->getRequestUri(),
        ]);
    }

    public function confirm(Request $request, string $user): Response|RedirectResponse
    {
        $account = $this->proof->accountForLink($request, $user);
        if ($account === null) {
            return response()->view('email-proof.show', ['state' => 'invalid'], 403);
        }

        $this->proof->proveCurrentAddress($account);

        return redirect()->to($request->getRequestUri(), 303);
    }
}
