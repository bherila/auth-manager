<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\Mail\MailAttention;
use Illuminate\Contracts\View\View;

/**
 * Bounced mail that needs a provider administrator's attention (docs/mail-delivery.md). Invitations
 * are named by application, inviter and number, never by the invited address: provider
 * administration does not include seeing an application's invitations, which stay on its access
 * page for the people who manage it.
 */
final class MailDeliveryController
{
    public function page(MailAttention $attention): View
    {
        $invitations = $attention->invitationList();

        return view('admin.mail-delivery', [
            'accounts' => $attention->accountList(),
            'invitations' => $invitations,
            'applicationNames' => RegisteredApplication::query()->whereIn('key', $invitations->pluck('application')->unique())->pluck('name', 'key'),
            'invitationDays' => MailAttention::INVITATION_DAYS,
        ]);
    }
}
