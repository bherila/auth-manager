<?php

namespace BWH\AuthManager\Services\AccessLists;

use RuntimeException;

/** An invitation the application's `invite` entries or the inviter's allowance does not permit. */
final class InviteRefused extends RuntimeException
{
    public const NOT_PERMITTED = 'invite_not_permitted';

    public const ALLOWANCE_SPENT = 'invite_allowance_spent';

    public const ALLOWANCE_EXPIRED = 'invite_allowance_expired';

    public function __construct(public readonly string $error, string $message)
    {
        parent::__construct($message);
    }
}
