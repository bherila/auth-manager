<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

use BWH\AuthManager\Models\User;

/**
 * What a person may be issued for one API resource, for exactly the scopes asked about.
 *
 * Only {@see ApplicationEligibility} makes one, and {@see AgentCredentials} takes one for every
 * grant it creates, so a new way to issue cannot skip the application by accident.
 */
final readonly class EligibilityDecision
{
    /**
     * @param  list<string>  $asked
     * @param  list<string>  $scopes  what may be issued: empty when refused or when nobody could answer
     * @param  bool  $answered  false when there was no usable answer, which refuses nobody
     */
    private function __construct(
        private string $subject,
        private string $api,
        private string $resource,
        public array $asked,
        public array $scopes,
        public bool $answered,
        public ?string $reason,
    ) {}

    /**
     * @param  array{api: string, resource: string, requires: list<string>}  $target
     * @param  list<string>  $asked
     * @param  array{allowed_scopes: list<string>, reason: string|null}|null  $answer
     */
    public static function from(User $user, array $target, array $asked, ?array $answer): self
    {
        $scopes = array_values(array_intersect($asked, $answer['allowed_scopes'] ?? []));
        // The resource would refuse a token without a scope it requires, so none is offered.
        if (array_diff($target['requires'], $scopes)) {
            $scopes = [];
        }

        return new self($user->providerSubject(), $target['api'], $target['resource'], $asked, $scopes, $answer !== null, $answer['reason'] ?? null);
    }

    public function refused(): bool
    {
        return $this->answered && $this->scopes === [];
    }

    /** @return list<string> */
    public function withheld(): array
    {
        return array_values(array_diff($this->asked, $this->scopes));
    }

    /**
     * Whether this decision is about this person and resource.
     *
     * @param  array{api: string, resource: string}  $target
     */
    public function concerns(User $user, array $target): bool
    {
        return $this->subject === $user->providerSubject() && $this->api === $target['api'] && $this->resource === $target['resource'];
    }

    /** Why the application refused, in the provider's words: an application sends a code, never text. */
    public function explanation(string $application, string $api): string
    {
        return match ($this->reason) {
            'not_provisioned' => __("You don't have an account in :application yet. Ask its administrator.", ['application' => $application]),
            'suspended' => __('Your account in :application is suspended. Ask its administrator.', ['application' => $application]),
            default => __('Your account does not have access to :api in :application. Ask its administrator.', ['api' => $api, 'application' => $application]),
        };
    }
}
