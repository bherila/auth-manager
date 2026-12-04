<?php

namespace BWH\AuthManager\Services\Mail;

use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\User;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection;

/**
 * Bounced mail a provider administrator can act on (docs/mail-delivery.md). Nothing is dismissed:
 * each entry clears itself once the cause is dealt with.
 *
 * - An account flagged by a hard bounce (`users.email_bounced_at`) until its address changes, the
 *   person proves it, or a later message to it is delivered. Deleted accounts are not listed.
 * - An invitation sent from the provider's access pages whose latest email bounced, hard or soft,
 *   in the last {@see self::INVITATION_DAYS} days, until it is sent again, revoked or accepted.
 *   Invitations an application requested for itself and sign-up links someone asked for are not
 *   listed: nobody here sent them or can resend them.
 */
final class MailAttention
{
    public const INVITATION_DAYS = 14;

    public function count(): int
    {
        return $this->accounts()->count() + $this->invitations()->count();
    }

    /** @return Collection<int, User> */
    public function accountList(int $limit = 100): Collection
    {
        return $this->accounts()->orderByDesc('email_bounced_at')->limit($limit)->get();
    }

    /** @return Collection<int, AccessInvitation> */
    public function invitationList(int $limit = 100): Collection
    {
        return $this->invitations()->with(['latestMail', 'inviter'])->latest('id')->limit($limit)->get();
    }

    /** @return Builder<User> */
    private function accounts(): Builder
    {
        return User::query()->whereNotNull('email_bounced_at');
    }

    /** @return Builder<AccessInvitation> */
    private function invitations(): Builder
    {
        return AccessInvitation::query()
            ->whereNull('accepted_at')->whereNull('revoked_at')
            ->whereNull('requesting_client_id')->where('registration', false)
            ->whereHas('latestMail', fn (Builder $mail) => $mail->where('state', OutboundMailMessage::STATE_BOUNCED)
                ->where('state_changed_at', '>=', now()->subDays(self::INVITATION_DAYS)));
    }
}
