<?php

namespace BWH\AuthManager\Services\AccessLists;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Support\Facades\DB;

/**
 * Moves a directory that still holds grants-and-groups access onto access lists, the only
 * access model since 2026-12 (docs/application-access-lists.md). Run by the migration that
 * retired the old model and after importing an older directory archive; with nothing left to
 * move it changes nothing.
 *
 * Every registered application without a list gets one built from what grants it today:
 *  - a person allow entry for each active account with a direct grant to one of its clients;
 *  - a group allow entry for each group linked to one of its clients;
 *  - an Everyone allow entry when the operator enabled sign-up through it, which keeps
 *    sign-up open and also allows every existing account.
 * Its current holders are recorded as admitted, then its grants are brought in line with the
 * list. Apart from the Everyone entry, nobody's access changes.
 *
 * A group link to a client outside every registered application has no list to move to: the
 * grants it gave are kept as direct grants and the link goes.
 *
 * Audited as `access_list_activated` (one row per application, `upgraded: true`) and
 * `access_group_links_retired`.
 */
class LegacyAccessUpgrade
{
    public const EVENT_ACTIVATED = 'access_list_activated';

    public const EVENT_LINKS_RETIRED = 'access_group_links_retired';

    public function __construct(
        private readonly ApplicationAccessLists $lists,
        private readonly ProviderAdministrators $administrators,
    ) {}

    /** Whether anything is left to move. */
    public function pending(): bool
    {
        return RegisteredApplication::query()->whereNull('access_list_enabled_at')->exists()
            || DB::table('access_group_clients')->exists();
    }

    /**
     * @return array{applications: list<array{key: string, entries: int, everyone: bool, granted: int, revoked: int}>, links_retired: int, grants_kept: int}
     */
    public function run(): array
    {
        return DB::transaction(function (): array {
            $users = $this->administrators->lockDirectory();
            $active = $users->reject(static fn (User $user): bool => $user->trashed())
                ->mapWithKeys(static fn (User $user): array => [(int) $user->getKey() => true])
                ->all();

            $applications = [];
            foreach (RegisteredApplication::query()->whereNull('access_list_enabled_at')->orderBy('id')->lockForUpdate()->get() as $application) {
                $applications[] = $this->upgrade($application, $active);
            }

            // What is left links groups to clients no registered application holds.
            $links = DB::table('access_group_clients')->count();
            $kept = 0;
            if ($links > 0) {
                $registered = DB::connection(config('passport.connection'))
                    ->table('registered_application_clients')
                    ->pluck('oauth_client_id')
                    ->map(static fn (mixed $id): string => (string) $id)
                    ->all();
                // Outside a registered application only a direct grant or a group link stands
                // behind a grant, so every grant that is not direct came from a link.
                $kept = DB::table('oauth_client_grants')
                    ->where('direct', false)
                    ->whereNotIn('oauth_client_id', $registered)
                    ->update(['direct' => true, 'updated_at' => now()]);
                DB::table('access_group_clients')->delete();
                $this->record(self::EVENT_LINKS_RETIRED, ['links' => $links, 'grants_kept' => $kept]);
            }

            return ['applications' => $applications, 'links_retired' => $links, 'grants_kept' => $kept];
        }, 3);
    }

    /**
     * @param  array<int, true>  $active
     * @return array{key: string, entries: int, everyone: bool, granted: int, revoked: int}
     */
    private function upgrade(RegisteredApplication $application, array $active): array
    {
        $clientIds = $this->lists->clientIds($application);
        $entries = 0;
        $direct = DB::table('oauth_client_grants')
            ->whereIn('oauth_client_id', $clientIds)
            ->where('direct', true)
            ->distinct()
            ->orderBy('subject')
            ->pluck('subject');
        foreach ($direct as $subject) {
            if (isset($active[(int) $subject])) {
                $entries += (int) $this->lists->put($application, ApplicationAccessEntry::PRINCIPAL_PERSON, ApplicationAccessEntry::EFFECT_ALLOW,
                    ApplicationAccessEntry::SOURCE_MIGRATION, subject: (int) $subject, overrideDeny: false)['changed'];
            }
        }
        $groups = DB::table('access_group_clients')
            ->whereIn('oauth_client_id', $clientIds)
            ->distinct()
            ->orderBy('access_group_id')
            ->pluck('access_group_id');
        foreach ($groups as $groupId) {
            $entries += (int) $this->lists->put($application, ApplicationAccessEntry::PRINCIPAL_GROUP, ApplicationAccessEntry::EFFECT_ALLOW,
                ApplicationAccessEntry::SOURCE_MIGRATION, groupId: (int) $groupId, overrideDeny: false)['changed'];
        }
        $everyone = in_array($application->key, (array) config('auth-manager.application_registration.applications', []), true);
        if ($everyone) {
            $entries += (int) $this->lists->put($application, ApplicationAccessEntry::PRINCIPAL_EVERYONE, ApplicationAccessEntry::EFFECT_ALLOW,
                ApplicationAccessEntry::SOURCE_MIGRATION, overrideDeny: false)['changed'];
        }
        DB::table('access_group_clients')->whereIn('oauth_client_id', $clientIds)->delete();

        // Before the grants change: people who hold the application today are recorded from
        // what admitted them then, not from the entries just created.
        $this->lists->backfillAdmissions($application);
        $diff = $this->lists->reconcileApplication($application);
        $application->forceFill(['access_list_enabled_at' => now()])->save();
        $this->record(self::EVENT_ACTIVATED, [
            'registered_application_id' => $application->getKey(),
            'registered_application_key' => $application->key,
            'upgraded' => true,
            'entries' => $entries,
            'everyone' => $everyone,
            'granted' => $diff['granted'],
            'revoked' => $diff['revoked'],
        ]);

        return ['key' => $application->key, 'entries' => $entries, 'everyone' => $everyone, 'granted' => count($diff['granted']), 'revoked' => count($diff['revoked'])];
    }

    /** @param array<string, mixed> $metadata */
    private function record(string $event, array $metadata): void
    {
        AuthAuditLog::create([
            'user_id' => null,
            'acting_user_id' => null,
            'email' => null,
            'event' => $event,
            'auth_method' => 'console',
            'succeeded' => true,
            'metadata' => $metadata,
        ]);
    }
}
