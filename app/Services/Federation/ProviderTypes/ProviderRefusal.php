<?php

namespace BWH\AuthManager\Services\Federation\ProviderTypes;

/** Why a validated upstream identity still cannot sign in here. */
final readonly class ProviderRefusal
{
    /**
     * @param  string  $audit  what the audit log records; never a claim's value
     * @param  string|null  $message  what the person can do about it, or null for the general message
     */
    public function __construct(public string $audit, public ?string $message = null) {}
}
