<?php

namespace BWH\AuthManager\Services\AccessLists;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationAdmission;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessGroupHierarchy;
use BWH\AuthManager\Services\OAuthTokenRevocationService;
use BWH\AuthManager\Support\Mount;
use BWH\AuthManager\Support\StaticApplicationClients;
use Carbon\CarbonImmutable;
use Carbon\CarbonInterface;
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
        private readonly AccessGroupHierarchy $hierarchy,
    ) {}

    /** The registered application this client belongs to, whose access list governs it. */
    public function governing(string $clientId): ?RegisteredApplication
    {
        $applicationId = DB::connection(config('passport.connection'))
            ->table('registered_application_clients')
            ->join('registered_applications', 'registered_applications.id', '=', 'registered_application_clients.registered_application_id')
            ->where('registered_application_clients.oauth_client_id', $clientId)
            ->value('registered_applications.id');

        return $applicationId === null ? null : RegisteredApplication::query()->find($applicationId);
    }

    /** @return Collection<int, RegisteredApplication> every registered application */
    public function governed(): Collection
    {
        return RegisteredApplication::query()->orderBy('id')->get();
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
        if ($person->trashed() || $person->isMerged()) {
            return new Collection;
        }

        return ApplicationAccessEntry::query()
            ->where('registered_application_id', $application->getKey())
            ->where('verb', $verb)
            ->whereIn('principal_key', $this->principalKeys($person))
            ->sharedLock()
            ->get()
            ->sortBy(static fn (ApplicationAccessEntry $entry): string => ($entry->effect === ApplicationAccessEntry::EFFECT_DENY ? '0' : '1').$entry->principal_key)
            ->values();
    }

    /** @return list<string> */
    private function principalKeys(User $person): array
    {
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

        return $keys;
    }

    /**
     * Resolve access to the manager directory in bulk, walking nested groups once.
     * Actual page reads and changes always recheck both permissions on the application.
     *
     * @return list<int>
     */
    public function signInManagementIds(User $person): array
    {
        if (! $person->canLogin() || $person->isTestLogin()) {
            return [];
        }
        $candidates = ApplicationAccessEntry::query()->where('verb', ApplicationAccessEntry::VERB_MANAGE_SIGN_IN)
            ->where('effect', ApplicationAccessEntry::EFFECT_ALLOW)->distinct()->pluck('registered_application_id');
        if ($candidates->isEmpty()) {
            return [];
        }

        $entries = ApplicationAccessEntry::query()->whereIn('registered_application_id', $candidates)
            ->whereIn('verb', [ApplicationAccessEntry::VERB_MANAGE_SIGN_IN, ApplicationAccessEntry::VERB_ACCESS])
            ->whereIn('principal_key', $this->principalKeys($person))->get(['registered_application_id', 'verb', 'effect']);

        return $entries->groupBy('registered_application_id')
            ->filter(fn (Collection $rows): bool => $this->decision($rows->where('verb', ApplicationAccessEntry::VERB_MANAGE_SIGN_IN))['allowed']
                && $this->decision($rows->where('verb', ApplicationAccessEntry::VERB_ACCESS))['allowed'])
            ->keys()->all();
    }

    /**
     * Evaluate the list for one person: any matching deny refuses, otherwise any matching
     * allow grants, otherwise nothing does.
     *
     * @return array{allowed: bool, deciding: Collection<int, ApplicationAccessEntry>, matching: Collection<int, ApplicationAccessEntry>}
     */
    public function explain(User $person, RegisteredApplication $application, string $verb = ApplicationAccessEntry::VERB_ACCESS): array
    {
        return $this->decision($this->matching($person, $application, $verb));
    }

    /**
     * @param  Collection<int, ApplicationAccessEntry>  $matching
     * @return array{allowed: bool, deciding: Collection<int, ApplicationAccessEntry>, matching: Collection<int, ApplicationAccessEntry>}
     */
    private function decision(Collection $matching): array
    {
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
     * Person allow entries for every account holding a grant to one of these clients, so that
     * mapping a client to the application keeps everyone who could already sign in with it. An
     * existing deny is left as it is.
     *
     * @param  list<string>  $clientIds
     * @return int the entries created
     */
    public function adoptGrants(RegisteredApplication $application, array $clientIds): int
    {
        if ($clientIds === []) {
            return 0;
        }
        $subjects = DB::table('oauth_client_grants')
            ->whereIn('oauth_client_id', $clientIds)
            ->whereIn('subject', User::query()->select('id'))
            ->distinct()
            ->orderBy('subject')
            ->pluck('subject');
        $created = 0;
        foreach ($subjects as $subject) {
            $created += (int) $this->put($application, ApplicationAccessEntry::PRINCIPAL_PERSON, ApplicationAccessEntry::EFFECT_ALLOW,
                ApplicationAccessEntry::SOURCE_MIGRATION, subject: (int) $subject, overrideDeny: false)['changed'];
        }

        return $created;
    }

    /** Shared with console previews. A null effect means removal. */
    public function validateEntry(string $principal, string $verb, ?string $effect, ?int $groupId, ?int $subject): void
    {
        if (! in_array($principal, ApplicationAccessEntry::PRINCIPALS, true) || ($effect !== null && ! in_array($effect, ApplicationAccessEntry::EFFECTS, true))) {
            throw ValidationException::withMessages(['entry' => __('Unknown principal or effect.')]);
        }
        if (! in_array($verb, ApplicationAccessEntry::VERBS, true)) {
            throw ValidationException::withMessages(['verb' => __('Unknown verb.')]);
        }
        if (! ApplicationAccessEntry::principalMayHold($principal, $verb, $effect)) {
            if ($verb === ApplicationAccessEntry::VERB_OFFER_GROUP) {
                throw ValidationException::withMessages(['principal' => __('Only groups can be made available to sign-in managers.')]);
            }
            throw ValidationException::withMessages(['principal' => in_array($verb, ApplicationAccessEntry::ADMINISTRATION_VERBS, true)
                ? __('Administration is given to people, groups or Administrators, never to Everyone or Authenticated Users.')
                : __('Only people with an account can invite: use Authenticated Users instead of Everyone.')]);
        }
        if (in_array($principal, ApplicationAccessEntry::ALLOW_ONLY_PRINCIPALS, true) && $effect === ApplicationAccessEntry::EFFECT_DENY) {
            throw ValidationException::withMessages(['effect' => __('Everyone and Authenticated Users can be allowed or left unset, never denied: a deny would override every other entry.')]);
        }
        if (($principal === ApplicationAccessEntry::PRINCIPAL_GROUP) !== ($groupId !== null)
            || ($principal === ApplicationAccessEntry::PRINCIPAL_PERSON) !== ($subject !== null)) {
            throw ValidationException::withMessages(['entry' => __('A group entry names a group and a person entry names a person.')]);
        }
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
        $this->validateEntry($principal, $verb, $effect, $groupId, $subject);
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

            if ($granted !== [] && $person instanceof User) {
                $this->admit($person, $application);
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

            if ($apply) {
                $subjects = array_values(array_unique(array_column($granted, 'subject')));
                foreach (User::query()->whereKey($subjects)->orderBy('id')->get() as $person) {
                    $this->admit($person, $application);
                }
            }

            return ['granted' => $granted, 'revoked' => $revoked, 'direct_changed' => $directChanged];
        });
    }

    /**
     * Record how the person first gained access to the application, once. The deciding allow
     * entry says how, preferring the most specific: their own entry (with its source and, for
     * an invitation, who invited them), then a group, then a built-in principal. Nothing is
     * written for a person the list does not allow, or who already has an admission.
     */
    public function admit(User $person, RegisteredApplication $application, ?CarbonInterface $at = null): ?ApplicationAdmission
    {
        $exists = ApplicationAdmission::query()
            ->where('registered_application_id', $application->getKey())
            ->where('subject', $person->getKey())
            ->exists();
        if ($exists) {
            return null;
        }
        $explanation = $this->explain($person, $application);
        if (! $explanation['allowed']) {
            return null;
        }
        $rank = [
            ApplicationAccessEntry::PRINCIPAL_PERSON => 0,
            ApplicationAccessEntry::PRINCIPAL_GROUP => 1,
            ApplicationAccessEntry::PRINCIPAL_ADMINISTRATORS => 2,
            ApplicationAccessEntry::PRINCIPAL_ALL_USERS => 3,
            ApplicationAccessEntry::PRINCIPAL_EVERYONE => 4,
        ];
        /** @var ApplicationAccessEntry $entry */
        $entry = $explanation['deciding']->sortBy(static fn (ApplicationAccessEntry $entry): string => $rank[$entry->principal].'|'.$entry->principal_key)->first();

        return $this->record($person, $application, ...match ($entry->principal) {
            ApplicationAccessEntry::PRINCIPAL_PERSON => [
                $entry->source,
                $entry->source_id,
                in_array($entry->source, [ApplicationAccessEntry::SOURCE_INVITATION, ApplicationAccessEntry::SOURCE_CODE], true) ? $entry->created_by : null,
            ],
            ApplicationAccessEntry::PRINCIPAL_GROUP => [ApplicationAdmission::SOURCE_GROUP, (string) $entry->access_group_id, null],
            default => [$entry->principal, null, null],
        }, at: $at);
    }

    /**
     * Admissions for people who already hold the application when its list is turned on: an
     * accepted invitation to it says who invited them; anyone else is recorded as `migration`,
     * from their earliest grant.
     *
     * @return int admissions written
     */
    public function backfillAdmissions(RegisteredApplication $application): int
    {
        $clientIds = $this->clientIds($application);
        if ($clientIds === []) {
            return 0;
        }
        $held = DB::table('oauth_client_grants')
            ->whereIn('oauth_client_id', $clientIds)
            ->groupBy('subject')
            ->orderBy('subject')
            ->selectRaw('subject, min(created_at) as first_granted_at')
            ->get();
        $written = 0;
        foreach ($held as $row) {
            $person = User::withTrashed()->find($row->subject);
            if (! $person instanceof User || $person->trashed()) {
                continue;
            }
            $invitation = DB::table('access_invitations')
                ->where('application', $application->key)
                ->where('accepted_user_id', $row->subject)
                ->whereNotNull('accepted_at')
                ->orderBy('accepted_at')
                ->orderBy('id')
                ->first(['id', 'inviter_id', 'accepted_at']);
            $admission = $invitation === null
                ? $this->record($person, $application, ApplicationAccessEntry::SOURCE_MIGRATION, null, null,
                    at: $row->first_granted_at === null ? null : CarbonImmutable::parse($row->first_granted_at))
                : $this->record($person, $application, ApplicationAccessEntry::SOURCE_INVITATION, (string) $invitation->id,
                    $invitation->inviter_id === null ? null : (int) $invitation->inviter_id, at: CarbonImmutable::parse($invitation->accepted_at));
            $written += $admission === null ? 0 : 1;
        }

        return $written;
    }

    private function record(User $person, RegisteredApplication $application, string $source, ?string $sourceId, ?int $invitedBy, ?CarbonInterface $at = null): ?ApplicationAdmission
    {
        $inserted = DB::table('application_admissions')->insertOrIgnore([
            'registered_application_id' => $application->getKey(),
            'subject' => $person->getKey(),
            'source' => $source,
            'source_id' => $sourceId,
            'invited_by' => $invitedBy !== null && User::withTrashed()->whereKey($invitedBy)->exists() ? $invitedBy : null,
            'admitted_at' => $at ?? now(),
            'created_at' => now(),
            'updated_at' => now(),
        ]) === 1;

        return $inserted ? ApplicationAdmission::query()
            ->where('registered_application_id', $application->getKey())
            ->where('subject', $person->getKey())
            ->first() : null;
    }

    /**
     * Applications whose list has an entry for this group or a group containing it. A change to
     * the group's members changes who those lists allow.
     *
     * @return Collection<int, RegisteredApplication>
     */
    public function governedByGroup(int $groupId): Collection
    {
        $ids = ApplicationAccessEntry::query()
            ->whereIn('access_group_id', $this->hierarchy->withContaining([$groupId]))
            ->sharedLock()
            ->distinct()
            ->pluck('registered_application_id');

        return RegisteredApplication::query()->whereKey($ids)->orderBy('id')->get();
    }

    /**
     * Whether people without an account may create one through the application: its list
     * allows Everyone.
     */
    public function allowsSignUp(RegisteredApplication $application): bool
    {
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
        // Everyone includes every account, so it allows them exactly as Authenticated Users does.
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
        // A group entry reaches the members of the groups nested in it too.
        $members = fn (array $groupIds): array => array_fill_keys(
            array_map(static fn (string $subject): int => (int) $subject, $this->hierarchy->membersOf($groupIds)), true);

        $personAllow = $people(ApplicationAccessEntry::EFFECT_ALLOW);
        $personDeny = $people(ApplicationAccessEntry::EFFECT_DENY);
        $groupAllow = $members($groups(ApplicationAccessEntry::EFFECT_ALLOW));
        $groupDeny = $members($groups(ApplicationAccessEntry::EFFECT_DENY));
        $testClients = null;

        $wanted = [];
        $candidates = User::query()->whereNull('merged_into_id')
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

    /**
     * The person's groups and every group containing one of them.
     *
     * @return list<int>
     */
    private function groupIds(int $subject): array
    {
        return $this->hierarchy->groupsOf($subject);
    }
}
