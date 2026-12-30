<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\PasskeyOffer;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

/** Offers a first passkey after a forgotten password was replaced ({@see PasskeyOffer}). */
final class PasskeyOfferController
{
    public function __invoke(Request $request, PasskeyOffer $offer): Response|RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();
        if (! $offer->open($request, $user)) {
            return redirect()->to($offer->destination($request, $user));
        }

        $response = response()->view('passkey-offer', [
            'application' => $offer->application($request, $user)?->name,
            'continueUrl' => $offer->destination($request, $user),
        ])->header('Cache-Control', 'no-store, private');
        $offer->markShown($request);

        return $response;
    }
}
