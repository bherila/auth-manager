<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\AuthManager\Services\AccessLists\InviteCodes;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use Illuminate\Console\Command;

/** Gives back invitations and personal links that expired unused, for applications that return them. */
final class ReturnExpiredInvites extends Command
{
    protected $signature = 'auth-manager:return-expired-invites';

    protected $description = 'Give back invitations that expired unaccepted, for applications set to return them';

    public function handle(AccessInvitationService $invitations, InviteCodes $codes): int
    {
        $returned = $invitations->returnExpired() + $codes->returnExpiredLinks();
        $this->info("Returned {$returned} expired invitations.");

        return self::SUCCESS;
    }
}
