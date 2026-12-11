<?php

namespace BWH\AuthManager\Support;

/** Whether an application is the provider itself, so copy never says "X uses X for sign-in". */
final class ServiceName
{
    public static function isShownFor(string $applicationName): bool
    {
        return mb_strtolower(trim($applicationName)) !== mb_strtolower(trim((string) config('app.name')));
    }
}
