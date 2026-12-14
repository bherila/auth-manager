<?php

namespace BWH\AuthManager\Services\AccessLists;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;

/**
 * Moves the delegated-administration roles onto application access lists, where they are given
 * since 2026-12 (docs/application-access-lists.md, "Administration through the application").
 * Run by the migration that retired the roles and after importing an older directory archive;
 * with no such role left it changes nothing.
 *
 * Each `access-<permission>:<application>` role a person holds becomes an allow entry for that
 * person on the application's list, with the matching verb: view, manage, directory, or
 * invite_roles for `access-invite`. `*` (every application) becomes an entry on every
 * application registered now; one registered later is not covered. A role naming an application
 * that is not registered gave nothing, since the access pages reach only registered
 * applications, and is dropped. An existing deny for the person is left as it is. Then the roles
 * are taken off the person, so nothing reads them twice. Nobody's administration changes.
 *
 * Audited as `delegated_roles_moved`, one row per person.
 */
class DelegatedRolesUpgrade
{
    public const EVENT_MOVED = 'delegated_roles_moved';

    /** The retired role prefix and the verb each permission became. */
    public const VERBS = [
        'view' => ApplicationAccessEntry::VERB_VIEW,
        'manage' => ApplicationAccessEntry::VERB_MANAGE,
        'directory' => ApplicationAccessEntry::VERB_DIRECTORY,
        'invite' => ApplicationAccessEntry::VERB_INVITE_ROLES,
    ];

    private const ROLE = '/^access-(view|manage|directory|invite):(.+)$/D';

    public function __construct(
        private readonly ApplicationAccessLists $lists,
        private readonly ProviderAdministrators $administrators,
    ) {}

    /** Whether anyone still holds a delegated-administration role. */
    public function pending(): bool
    {
        return $this->holders()->get()->contains(
            static fn (User $person): bool => preg_grep(self::ROLE, $person->roleNames()) !== []);
    }

    /**
     * @return array{people: int, entries: int, dropped: list<string>}
     */
    public function run(): array
    {
        return DB::transaction(function (): array {
            $this->administrators->lockDirectory();
            $applications = RegisteredApplication::query()->orderBy('id')->lockForUpdate()->get()->keyBy('key');
            $people = 0;
            $created = 0;
            $dropped = [];
            foreach ($this->holders()->orderBy('id')->lockForUpdate()->get() as $person) {
                $moved = [];
                $kept = [];
                $unregistered = [];
                foreach ($person->roleNames() as $role) {
                    if (preg_match(self::ROLE, $role, $match) !== 1) {
                        $kept[] = $role;

                        continue;
                    }
                    $targets = $match[2] === '*' ? $applications->values()->all() : array_filter([$applications->get($match[2])]);
                    if ($targets === []) {
                        $unregistered[] = $role;
                    }
                    foreach ($targets as $application) {
                        // A deleted account keeps no administration: its role is simply taken off.
                        if ($person->trashed()) {
                            continue;
                        }
                        $put = $this->lists->put($application, ApplicationAccessEntry::PRINCIPAL_PERSON, ApplicationAccessEntry::EFFECT_ALLOW,
                            ApplicationAccessEntry::SOURCE_MIGRATION, subject: (int) $person->getKey(), overrideDeny: false,
                            verb: self::VERBS[$match[1]]);
                        $created += (int) $put['changed'];
                        $moved[] = ['application' => $application->key, 'verb' => self::VERBS[$match[1]], 'created' => $put['changed']];
                    }
                }
                if ($moved === [] && $unregistered === [] && count($kept) === count($person->roleNames())) {
                    continue;
                }
                // Every account has at least the plain `user` role, as a new account starts.
                $person->forceFill(['user_role' => $kept === [] ? 'user' : implode(',', $kept)])->save();
                $people++;
                array_push($dropped, ...$unregistered);
                AuthAuditLog::create([
                    'user_id' => $person->getKey(),
                    'acting_user_id' => null,
                    'email' => $person->email,
                    'event' => self::EVENT_MOVED,
                    'auth_method' => 'console',
                    'succeeded' => true,
                    'metadata' => ['entries' => $moved, 'unregistered_roles' => $unregistered],
                ]);
            }

            return ['people' => $people, 'entries' => $created, 'dropped' => array_values(array_unique($dropped))];
        }, 3);
    }

    /** @return Builder<User> */
    private function holders(): Builder
    {
        return User::withTrashed()->where('user_role', 'like', '%access-%');
    }
}
