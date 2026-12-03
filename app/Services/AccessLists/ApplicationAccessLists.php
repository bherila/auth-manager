<?php

namespace BWH\AuthManager\Services\AccessLists;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\OAuthTokenRevocationService;
use BWH\AuthManager\Support\Mount;
use BWH\AuthManager\Support\StaticApplicationClients;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

/**
 * Application access lists (docs/application-access-lists.md): their entries, how they are
 * evaluated, and the `oauth_client_grants` rows they materialize. Sign-in keeps reading those
 * rows; for an application whose list is active, this is the only code that writes them.
 *
 * Reads that decide a write are locking reads, so they see the latest committed entries and
 * memberships rather than a repeatable-read snapshot taken before the caller's locks.
 */
class ApplicationAccessLists
{
    public function __construct(
        private readonly OAuthTokenRevocationService $tokens,
        private readonly StaticApplicationClients $clients,
    ) {}

    /** The application whose active access list governs this client, if there is one. */
    public function governing(string $clientId): ?RegisteredApplication
    {
        $applicationId = DB::connection(config('passport.connection'))
            ->table('registered_application_clients')
            ->join('registered_applications', 'registered_applications.id', '=', 'registered_application_clients.registered_application_id')
            ->where('registered_application_clients.oauth_client_id', $clientId)
            ->whereNotNull('registered_applications.access_list_enabled_at')
            ->value('registered_applications.id');

        return $applicationId === null ? null : RegisteredApplication::query()->find($applicationId);
    }

    /** @return Collection<int, RegisteredApplication> every application with an active list */
    public function governed(): Collection
    {
        return RegisteredApplication::query()->whereNotNull('access_list_enabled_at')->orderBy('id')->get();
    }

    /**
     * The application's clients that its list governs: every active client mapped to it.
     *
     * @return list<string>
     */
    public function clientIds(RegisteredApplication $application): array
    {
        $mapped = DB::connection(config('passport.connection'))
            ->table('registered_application_clients')
            ->where('registered_application_id', $application->getKey())
            ->pluck('oauth_client_id')
            ->map(static fn (mixed $id): string => (string) $id)
            ->all();

        return PassportClient::query()
            ->whereKey($mapped)
            ->where('revoked', false)
            ->orderBy('id')
            ->pluck('id')
            ->map(static fn (mixed $id): string => (string) $id)
            ->all();
    }

    /** @return Collection<int, ApplicationAccessEntry> */
    public function entries(RegisteredApplication $application, string $verb = ApplicationAccessEntry::VERB_ACCESS): Collection
    {
        return ApplicationAccessEntry::query()
            ->where('registered_application_id', $application->getKey())
            ->where('verb', $verb)
            ->orderByRaw("case principal when 'everyone' then 0 when 'all_users' then 1 when 'administrators' then 2 when 'group' then 3 else 4 end")
            ->orderBy('id')
            ->get();
    }

    /**
     * The entries that match this person, deny before allow. A deleted account matches
     * nothing. A test login is matched only by an entry for that person. Administrators
     * matches whoever holds the provider `admin` role now.
     *
     * @return Collection<int, ApplicationAccessEntry>
     */
    public function matching(User $person, RegisteredApplication $application, string $verb = ApplicationAccessEntry::VERB_ACCESS): Collection
    {
        if ($person->trashed()) {
            return new Collection;
        }
        $keys = [ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_PERSON, subject: (int) $person->getKey())];
        if (! $person->isTestLogin()) {
            $keys[] = ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_EVERYONE);
            $keys[] = ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_ALL_USERS);
            if ($person->hasRole('admin')) {
                $keys[] = ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_ADMINISTRATORS);
            }
            foreach ($this->groupIds((int) $person->getKey()) as $groupId) {
                $keys[] = ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_GROUP, $groupId);
            }
        }

        return ApplicationAccessEntry::query()
            ->where('registered_application_id', $application->getKey())
            ->where('verb', $verb)
            ->whereIn('principal_key', $keys)
            ->sharedLock()
            ->get()
            ->sortBy(static fn (ApplicationAccessEntry $entry): string => ($entry->effect === ApplicationAccessEntry::EFFECT_DENY ? '0' : '1').$entry->principal_key)
            ->values();
    }

    /**
     * Evaluate the list for one person: any matching deny refuses, otherwise any matching
     * allow grants, otherwise nothing does.
     *
     * @return array{allowed: bool, deciding: Collection<int, ApplicationAccessEntry>, matching: Collection<int, ApplicationAccessEntry>}
     */
    public function explain(User $person, RegisteredApplication $application, string $verb = ApplicationAccessEntry::VERB_ACCESS): array
    {
        $matching = $this->matching($person, $application, $verb);
        $denies = $matching->where('effect', ApplicationAccessEntry::EFFECT_DENY)->values();
        if ($denies->isNotEmpty()) {
            return ['allowed' => false, 'deciding' => $denies, 'matching' => $matching];
        }

        return [
            'allowed' => $matching->isNotEmpty(),
            'deciding' => $matching->where('effect', ApplicationAccessEntry::EFFECT_ALLOW)->values(),
            'matching' => $matching,
        ];
    }

    public function allows(User $person, RegisteredApplication $application, string $verb = ApplicationAccessEntry::VERB_ACCESS): bool
    {
        return $this->explain($person, $application, $verb)['allowed'];
    }

    /**
     * Set one entry, replacing the principal's entry if it has one. Unless $overrideDeny, an
     * existing deny is left as it is: an invitation or a registration never undoes an
     * administrator's decision to keep someone out. An existing allow keeps its provenance.
     *
     * @return array{entry: ApplicationAccessEntry, previous: ?string, changed: bool}
     */
    public function put(
        RegisteredApplication $application,
        string $principal,
        string $effect,
        string $source,
        ?int $groupId = null,
        ?int $subject = null,
        ?int $createdBy = null,
        ?string $sourceId = null,
        bool $overrideDeny = true,
        string $verb = ApplicationAccessEntry::VERB_ACCESS,
    ): array {
        if (! in_array($principal, ApplicationAccessEntry::PRINCIPALS, true) || ! in_array($effect, ApplicationAccessEntry::EFFECTS, true)) {
            throw ValidationException::withMessages(['entry' => 'Unknown principal or effect.']);
        }
        if (in_array($principal, ApplicationAccessEntry::ALLOW_ONLY_PRINCIPALS, true) && $effect === ApplicationAccessEntry::EFFECT_DENY) {
            throw ValidationException::withMessages(['effect' => 'Everyone and All users can be allowed or left unset, never denied: a deny would override every other entry.']);
        }
        if (($principal === ApplicationAccessEntry::PRINCIPAL_GROUP) !== ($groupId !== null)
            || ($principal === ApplicationAccessEntry::PRINCIPAL_PERSON) !== ($subject !== null)) {
            throw ValidationException::withMessages(['entry' => 'A group entry names a group and a person entry names a person.']);
        }
        $key = ApplicationAccessEntry::keyFor($principal, $groupId, $subject);
        $existing = ApplicationAccessEntry::query()
            ->where('registered_application_id', $application->getKey())
            ->where('verb', $verb)
            ->where('principal_key', $key)
            ->lockForUpdate()
            ->first();

        if ($existing instanceof ApplicationAccessEntry) {
            $previous = $existing->effect;
            if ($previous === $effect || ($previous === ApplicationAccessEntry::EFFECT_DENY && ! $overrideDeny)) {
                return ['entry' => $existing, 'previous' => $previous, 'changed' => false];
            }
            $existing->forceFill([
                'effect' => $effect,
                'source' => $source,
                'source_id' => $sourceId,
                'created_by' => $createdBy,
            ])->save();

            return ['entry' => $existing, 'previous' => $previous, 'changed' => true];
        }

        $entry = ApplicationAccessEntry::query()->create([
            'registered_application_id' => $application->getKey(),
            'verb' => $verb,
            'principal' => $principal,
            'principal_key' => $key,
            'access_group_id' => $groupId,
            'subject' => $subject,
            'effect' => $effect,
            'source' => $source,
            'source_id' => $sourceId,
            'created_by' => $createdBy,
        ]);

        return ['entry' => $entry, 'previous' => null, 'changed' => true];
    }

    public function remove(RegisteredApplication $application, string $principalKey, string $verb = ApplicationAccessEntry::VERB_ACCESS): ?ApplicationAccessEntry
    {
        $entry = ApplicationAccessEntry::query()
            ->where('registered_application_id', $application->getKey())
            ->where('verb', $verb)
            ->where('principal_key', $principalKey)
            ->lockForUpdate()
            ->first();
        $entry?->delete();

        return $entry;
    }

    /**
     * Bring one person's grants for the application's clients in line with its list. A grant
     * that goes revokes the person's tokens for that client.
     *
     * @return array{granted: list<string>, revoked: list<string>}
     */
    public function reconcilePerson(string $subject, RegisteredApplication $application): array
    {
        return DB::transaction(function () use ($subject, $application): array {
            $person = User::withTrashed()->find($subject);
            $clientIds = $this->clientIds($application);
            $allowed = $person instanceof User && $this->allows($person, $application);
            $direct = $allowed && $this->hasPersonAllow((int) $subject, $application);
            $testClients = $person?->isTestLogin() ? $this->eligibleTestClientIds($clientIds) : null;
            $rows = DB::table('oauth_client_grants')
                ->where('subject', $subject)
                ->whereIn('oauth_client_id', $clientIds)
                ->lockForUpdate()
                ->get(['oauth_client_id', 'direct'])
                ->keyBy(static fn (object $row): string => (string) $row->oauth_client_id);

            $granted = [];
            $revoked = [];
            foreach ($clientIds as $clientId) {
                $wanted = $allowed && ($testClients === null || in_array($clientId, $testClients, true));
                $row = $rows->get($clientId);
                if ($wanted && $row === null) {
                    DB::table('oauth_client_grants')->insertOrIgnore([
                        'subject' => $subject, 'oauth_client_id' => $clientId, 'direct' => $direct,
                        'created_at' => now(), 'updated_at' => now(),
                    ]);
                    $granted[] = $clientId;
                } elseif ($wanted && (bool) $row->direct !== $direct) {
                    DB::table('oauth_client_grants')->where('subject', $subject)->where('oauth_client_id', $clientId)
                        ->update(['direct' => $direct, 'updated_at' => now()]);
                } elseif (! $wanted && $row !== null) {
                    DB::table('oauth_client_grants')->where('subject', $subject)->where('oauth_client_id', $clientId)->delete();
                    $this->tokens->forSubjectAndClient($subject, $clientId);
                    $revoked[] = $clientId;
                }
            }

            return ['granted' => $granted, 'revoked' => $revoked];
        });
    }

    /**
     * Recompute every grant for the application's clients from its list. Without $apply,
     * nothing is written: the result is the difference between the list and the grants.
     *
     * @return array{granted: list<array{subject: string, oauth_client_id: string}>, revoked: list<array{subject: string, oauth_client_id: string}>, direct_changed: int}
     */
    public function reconcileApplication(RegisteredApplication $application, bool $apply = true): array
    {
        return DB::transaction(function () use ($application, $apply): array {
            $clientIds = $this->clientIds($application);
            $wanted = $this->wantedGrants($application, $clientIds);
            $held = DB::table('oauth_client_grants')
                ->whereIn('oauth_client_id', $clientIds)
                ->orderBy('subject')
                ->orderBy('oauth_client_id')
                ->lockForUpdate()
                ->get(['subject', 'oauth_client_id', 'direct'])
                ->keyBy(static fn (object $row): string => $row->subject.'|'.$row->oauth_client_id);

            $granted = [];
            $revoked = [];
            $directChanged = 0;
            foreach ($wanted as $key => $direct) {
                [$subject, $clientId] = explode('|', $key, 2);
                $row = $held->get($key);
                if ($row === null) {
                    $granted[] = ['subject' => $subject, 'oauth_client_id' => $clientId];
                    if ($apply) {
                        DB::table('oauth_client_grants')->insertOrIgnore([
                            'subject' => $subject, 'oauth_client_id' => $clientId, 'direct' => $direct,
                            'created_at' => now(), 'updated_at' => now(),
                        ]);
                    }
                } elseif ((bool) $row->direct !== $direct) {
                    $directChanged++;
                    if ($apply) {
                        DB::table('oauth_client_grants')->where('subject', $subject)->where('oauth_client_id', $clientId)
                            ->update(['direct' => $direct, 'updated_at' => now()]);
                    }
                }
            }
            foreach ($held as $key => $row) {
                if (array_key_exists($key, $wanted)) {
                    continue;
                }
                $revoked[] = ['subject' => (string) $row->subject, 'oauth_client_id' => (string) $row->oauth_client_id];
                if ($apply) {
                    DB::table('oauth_client_grants')->where('subject', $row->subject)->where('oauth_client_id', $row->oauth_client_id)->delete();
                    $this->tokens->forSubjectAndClient((string) $row->subject, (string) $row->oauth_client_id);
                }
            }

            return ['granted' => $granted, 'revoked' => $revoked, 'direct_changed' => $directChanged];
        });
    }

    /**
     * Applications whose list has an entry for this group. A change to the group's members
     * changes who those lists allow.
     *
     * @return Collection<int, RegisteredApplication>
     */
    public function governedByGroup(int $groupId): Collection
    {
        $ids = ApplicationAccessEntry::query()
            ->where('access_group_id', $groupId)
            ->sharedLock()
            ->distinct()
            ->pluck('registered_application_id');

        return RegisteredApplication::query()->whereKey($ids)->whereNotNull('access_list_enabled_at')->orderBy('id')->get();
    }

    /**
     * Whether people without an account may create one through the application: its list
     * allows Everyone. An application without an active list answers null: the operator's
     * registration setting alone decides.
     */
    public function allowsSignUp(RegisteredApplication $application): ?bool
    {
        if (! $application->hasActiveAccessList()) {
            return null;
        }

        return ApplicationAccessEntry::query()
            ->where('registered_application_id', $application->getKey())
            ->where('verb', ApplicationAccessEntry::VERB_ACCESS)
            ->where('principal_key', ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_EVERYONE))
            ->where('effect', ApplicationAccessEntry::EFFECT_ALLOW)
            ->exists();
    }

    /** Whether the client may be used by a test login: an active static authorization-code client of this provider. */
    public function eligibleTestClient(PassportClient $client): bool
    {
        $provider = config('auth.guards.'.Mount::apiGuard().'.provider');

        return $this->clients->eligible($client)
            && ($client->provider === null || (is_string($provider) && $client->provider === $provider));
    }

    /**
     * subject|client => direct, for every grant the list wants.
     *
     * @param  list<string>  $clientIds
     * @return array<string, bool>
     */
    private function wantedGrants(RegisteredApplication $application, array $clientIds): array
    {
        if ($clientIds === []) {
            return [];
        }
        $entries = ApplicationAccessEntry::query()
            ->where('registered_application_id', $application->getKey())
            ->where('verb', ApplicationAccessEntry::VERB_ACCESS)
            ->sharedLock()
            ->get();
        // Everyone includes every account, so it allows them exactly as All users does.
        $allUsers = $entries->contains(static fn (ApplicationAccessEntry $entry): bool => in_array($entry->principal, ApplicationAccessEntry::ALLOW_ONLY_PRINCIPALS, true)
            && $entry->effect === ApplicationAccessEntry::EFFECT_ALLOW);
        $administrators = $entries->firstWhere('principal', ApplicationAccessEntry::PRINCIPAL_ADMINISTRATORS)?->effect;
        $people = static fn (string $effect): array => $entries
            ->filter(static fn (ApplicationAccessEntry $entry): bool => $entry->principal === ApplicationAccessEntry::PRINCIPAL_PERSON && $entry->effect === $effect)
            ->mapWithKeys(static fn (ApplicationAccessEntry $entry): array => [(int) $entry->subject => true])
            ->all();
        $groups = static fn (string $effect): array => $entries
            ->filter(static fn (ApplicationAccessEntry $entry): bool => $entry->principal === ApplicationAccessEntry::PRINCIPAL_GROUP && $entry->effect === $effect)
            ->map(static fn (ApplicationAccessEntry $entry): int => (int) $entry->access_group_id)
            ->values()
            ->all();
        $members = fn (array $groupIds): array => $groupIds === [] ? [] : DB::table('access_group_members')
            ->whereIn('access_group_id', $groupIds)
            ->sharedLock()
            ->pluck('subject')
            ->mapWithKeys(static fn (mixed $subject): array => [(int) $subject => true])
            ->all();

        $personAllow = $people(ApplicationAccessEntry::EFFECT_ALLOW);
        $personDeny = $people(ApplicationAccessEntry::EFFECT_DENY);
        $groupAllow = $members($groups(ApplicationAccessEntry::EFFECT_ALLOW));
        $groupDeny = $members($groups(ApplicationAccessEntry::EFFECT_DENY));
        $testClients = null;

        $wanted = [];
        $candidates = User::query()
            ->when(! $allUsers && $administrators !== ApplicationAccessEntry::EFFECT_ALLOW,
                static fn ($query) => $query->whereKey(array_keys($personAllow + $groupAllow)))
            ->orderBy('id')
            ->get(['id', 'is_test_login', 'user_role']);
        foreach ($candidates as $user) {
            $id = (int) $user->getKey();
            $test = $user->isTestLogin();
            $administrator = ! $test && $administrators !== null && $user->hasRole('admin');
            if (isset($personDeny[$id]) || (! $test && isset($groupDeny[$id]))
                || ($administrator && $administrators === ApplicationAccessEntry::EFFECT_DENY)) {
                continue;
            }
            $allowed = isset($personAllow[$id]) || (! $test && ($allUsers || isset($groupAllow[$id])))
                || ($administrator && $administrators === ApplicationAccessEntry::EFFECT_ALLOW);
            if (! $allowed) {
                continue;
            }
            if ($test) {
                $testClients ??= $this->eligibleTestClientIds($clientIds);
            }
            foreach ($test ? $testClients : $clientIds as $clientId) {
                $wanted[$id.'|'.$clientId] = isset($personAllow[$id]);
            }
        }

        return $wanted;
    }

    /**
     * @param  list<string>  $clientIds
     * @return list<string>
     */
    private function eligibleTestClientIds(array $clientIds): array
    {
        return PassportClient::query()->whereKey($clientIds)->get()
            ->filter(fn (PassportClient $client): bool => $this->eligibleTestClient($client))
            ->map(static fn (PassportClient $client): string => (string) $client->getKey())
            ->sort()
            ->values()
            ->all();
    }

    private function hasPersonAllow(int $subject, RegisteredApplication $application): bool
    {
        return ApplicationAccessEntry::query()
            ->where('registered_application_id', $application->getKey())
            ->where('verb', ApplicationAccessEntry::VERB_ACCESS)
            ->where('principal_key', ApplicationAccessEntry::keyFor(ApplicationAccessEntry::PRINCIPAL_PERSON, subject: $subject))
            ->where('effect', ApplicationAccessEntry::EFFECT_ALLOW)
            ->sharedLock()
            ->exists();
    }

    /** @return list<int> */
    private function groupIds(int $subject): array
    {
        return DB::table('access_group_members')
            ->where('subject', $subject)
            ->sharedLock()
            ->pluck('access_group_id')
            ->map(static fn (mixed $id): int => (int) $id)
            ->all();
    }
}
