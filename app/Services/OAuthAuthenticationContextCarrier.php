<?php

namespace BWH\AuthManager\Services;

/** Hands a code's or refresh lineage's authentication context to the token issued from it, within a request. */
class OAuthAuthenticationContextCarrier
{
    /** @var array<string, array{auth_time: int|null, amr: string|null, acr: string|null}> */
    private array $contexts = [];

    /** @var array<string, bool> */
    private array $starting = [];

    /**
     * @param  array{auth_time: mixed, amr: mixed, acr: mixed}  $columns
     * @param  bool  $starts  whether this is a code, which starts a connection, rather than a refresh
     */
    public function carry(string $subject, array $columns, bool $starts = false): void
    {
        $this->starting[$subject] = $starts;
        $this->contexts[$subject] = [
            'auth_time' => $columns['auth_time'] === null ? null : (int) $columns['auth_time'],
            'amr' => is_string($columns['amr']) ? $columns['amr'] : null,
            'acr' => is_string($columns['acr']) ? $columns['acr'] : null,
        ];
    }

    /** @return array{auth_time: int|null, amr: string|null, acr: string|null} */
    public function columnsFor(string $subject): array
    {
        return $this->contexts[$subject] ?? ['auth_time' => null, 'amr' => null, 'acr' => null];
    }

    /** Whether this request exchanges a code rather than a refresh token; null when it does neither. */
    public function starts(string $subject): ?bool
    {
        return $this->starting[$subject] ?? null;
    }
}
