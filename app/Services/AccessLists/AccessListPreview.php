<?php

namespace BWH\AuthManager\Services\AccessLists;

use RuntimeException;

/** Rolls back an import preview's transaction, carrying what it would have done. */
final class AccessListPreview extends RuntimeException
{
    /** @param array{entries: list<array<string, mixed>>, group_links: int, granted: list<array{subject: string, oauth_client_id: string}>, revoked: list<array{subject: string, oauth_client_id: string}>, direct_changed: int, admissions: int, sign_up_enabled: bool, applied: bool} $result */
    public function __construct(public readonly array $result)
    {
        parent::__construct('Access list import preview.');
    }
}
