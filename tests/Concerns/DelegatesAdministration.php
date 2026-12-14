<?php

namespace Tests\Concerns;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\AccessLists\DelegatedRolesUpgrade;

/**
 * Give someone delegated administration of registered applications, written as the roles it
 * replaced (`access-manage:example-app,access-invite:*`), so a test reads as what it grants.
 */
trait DelegatesAdministration
{
    /**
     * Replace the person's administration entries with exactly what these roles described.
     * Other roles in the list are ignored; `*` means every application registered now.
     */
    protected function delegate(User $person, string $roles): User
    {
        ApplicationAccessEntry::query()->where('subject', $person->getKey())
            ->whereIn('verb', ApplicationAccessEntry::ADMINISTRATION_VERBS)->delete();
        $lists = app(ApplicationAccessLists::class);
        foreach (explode(',', strtolower($roles)) as $role) {
            if (preg_match('/^access-(view|manage|directory|invite):(.+)$/D', trim($role), $match) !== 1) {
                continue;
            }
            $applications = $match[2] === '*'
                ? RegisteredApplication::query()->get()
                : RegisteredApplication::query()->where('key', $match[2])->get();
            foreach ($applications as $application) {
                $lists->put($application, ApplicationAccessEntry::PRINCIPAL_PERSON, ApplicationAccessEntry::EFFECT_ALLOW,
                    ApplicationAccessEntry::SOURCE_ADMINISTRATOR, subject: (int) $person->getKey(),
                    verb: DelegatedRolesUpgrade::VERBS[$match[1]]);
            }
        }

        return $person;
    }
}
