<?php

namespace BWH\AuthManager\Services\DirectoryCopy;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessGroupHierarchy;
use BWH\AuthManager\Services\AccessLists\DelegatedRolesUpgrade;
use BWH\AuthManager\Services\AccessLists\LegacyAccessUpgrade;
use BWH\AuthManager\Services\IdentityCopy\TableSequence;
use BWH\AuthManager\Services\MinimumSignIn;
use BWH\AuthManager\Support\Mount;
use BWH\AuthManager\Support\ProviderSubjects;
use Illuminate\Database\Connection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use InvalidArgumentException;

/** A whole-directory move, separate from the stable selected-person identity-copy contract. */
final class DirectoryTransfer
{
    /** No session, live OAuth credential, recovery token or APP_KEY material is included. */
    public const COLUMNS = [
        'users' => ['id', 'subject', 'name', 'email', 'email_verified_at', 'password', 'user_role', 'last_login_date', 'disabled_at', 'credential_version', 'deleted_at', 'created_at', 'updated_at', 'password_removed_at', 'locale', 'merged_into_id'],
        'oauth_clients' => ['id', 'owner_type', 'owner_id', 'name', 'secret', 'provider', 'redirect_uris', 'grant_types', 'revoked', 'dynamically_registered_at', 'last_used_at', 'scopes', 'created_at', 'updated_at'],
        'passkeys' => ['id', 'user_id', 'credential_id', 'credential_id_hash', 'public_key', 'counter', 'aaguid', 'name', 'transports', 'last_used_at', 'rp_id', 'backup_eligible', 'created_at', 'updated_at'],
        'oauth_client_grants' => ['oauth_client_id', 'subject', 'direct', 'created_at', 'updated_at'],
        'access_groups' => ['id', 'name', 'description', 'auto_join', 'created_at', 'updated_at'],
        'access_group_members' => ['id', 'access_group_id', 'subject', 'created_at', 'updated_at'],
        'access_group_clients' => ['id', 'access_group_id', 'oauth_client_id', 'created_at', 'updated_at'],
        'access_group_opt_outs' => ['id', 'access_group_id', 'subject', 'created_at', 'updated_at'],
        'access_group_nestings' => ['id', 'access_group_id', 'member_group_id', 'created_at', 'updated_at'],
        'registered_applications' => ['id', 'key', 'name', 'launch_url', 'icon_url', 'enabled', 'access_list_enabled_at', 'default_invite_allowance', 'invitation_days', 'return_expired_invites', 'minimum_sign_in', 'minimum_sign_in_on_refresh', 'created_at', 'updated_at'],
        'registered_application_clients' => ['id', 'registered_application_id', 'oauth_client_id'],
        'application_access_entries' => ['id', 'registered_application_id', 'verb', 'principal', 'principal_key', 'access_group_id', 'subject', 'effect', 'source', 'source_id', 'created_by', 'created_at', 'updated_at'],
        'application_admissions' => ['id', 'registered_application_id', 'subject', 'source', 'source_id', 'invited_by', 'admitted_at', 'created_at', 'updated_at'],
        'application_invite_allowances' => ['id', 'registered_application_id', 'subject', 'remaining', 'expires_at', 'issued_by', 'created_at', 'updated_at'],
        'application_invite_codes' => ['id', 'registered_application_id', 'code_hash', 'hint', 'label', 'owner', 'max_uses', 'uses', 'expires_at', 'revoked_at', 'revoked_by', 'created_by', 'payload', 'personal', 'generated', 'allowance_subject', 'allowance_expires_at', 'allowance_settled_at', 'created_at', 'updated_at'],
        'application_invite_code_redemptions' => ['id', 'application_invite_code_id', 'user_id', 'redeemed_at'],
        'access_invitations' => ['id', 'application', 'email', 'email_normalized', 'token_hash', 'pending_key', 'inviter_id', 'inviter_credential_version', 'access', 'access_group_ids', 'groups_chosen_by', 'groups_chooser_credential_version', 'groups_outcome', 'expires_at', 'last_sent_at', 'link_handed_over', 'send_count', 'revoked_at', 'revoked_by', 'accepted_at', 'accepted_user_id', 'roles_status', 'roles_outcome', 'roles_request_id', 'roles_operation_id', 'roles_checked_at', 'requesting_client_id', 'invite_code_id', 'registration', 'allowance_subject', 'allowance_expires_at', 'allowance_settled_at', 'created_at', 'updated_at'],
        'identity_tombstones' => ['id', 'public_id', 'subject', 'provider_subject', 'tombstoned_at', 'purge_after', 'provider_purged_at', 'purge_reason', 'unacknowledged_clients', 'created_at', 'updated_at'],
        'identity_tombstone_clients' => ['id', 'identity_tombstone_id', 'oauth_client_id', 'oauth_client_name', 'acknowledged_at', 'created_at', 'updated_at'],
        ...FederationArchive::COLUMNS,
        'identity_merges' => ['id', 'public_id', 'user_id', 'into_user_id', 'subject', 'into_subject', 'merged_by', 'merged_at', 'created_at', 'updated_at'],
        'identity_merge_clients' => ['id', 'identity_merge_id', 'oauth_client_id', 'oauth_client_name', 'acknowledged_at', 'created_at', 'updated_at'],
    ];

    /** Boolean columns carried as '0' or '1', whichever form the driver returns. */
    private const FLAGS = ['access_invitations' => ['registration'], 'application_invite_codes' => ['personal', 'generated'], 'registered_applications' => ['return_expired_invites']];

    /** @return array<string, mixed> */
    public function snapshot(): array
    {
        $db = $this->connection();
        $sequence = new TableSequence($db);
        if (! $sequence->supported()) {
            throw new InvalidArgumentException('Directory copy supports SQLite, MySQL and MariaDB only.');
        }

        return $db->transaction(function () use ($db, $sequence): array {
            if ($db->table('users')->where('is_test_login', true)->whereNull('deleted_at')->exists()) {
                throw new InvalidArgumentException('Retire all test logins before exporting this directory; the archive must not turn temporary identities into permanent accounts.');
            }
            $tables = [];
            $floors = [];
            foreach (self::COLUMNS as $name => $columns) {
                $table = $this->table($name);
                $this->assertColumns($db, $table, $columns);
                $query = $db->table($table);
                foreach (in_array('id', $columns, true) ? ['id'] : ['oauth_client_id', 'subject'] as $order) {
                    $query->orderBy($order);
                }
                $rows = $query->get($columns)->map(static fn (object $row): array => (array) $row)->all();
                if ($name === 'oauth_clients') {
                    $rows = array_map(fn (array $row): array => $this->normalizeClient($row, false), $rows);
                }
                if ($name === 'users') {
                    foreach ($rows as &$row) {
                        // An account the previous release created while the column was being
                        // added is still known by its id.
                        $row['subject'] ??= (string) $row['id'];
                        if ((password_get_info((string) $row['password'])['algoName'] ?? 'unknown') === 'unknown') {
                            // Unknown legacy material could even be plaintext. Carry only
                            // the need for recovery, never an unrecognized credential value.
                            $row['password'] = null;
                        }
                    }
                    unset($row);
                }
                if ($name === 'identity_tombstones') {
                    foreach ($rows as &$row) {
                        $row['provider_subject'] ??= (string) $row['subject'];
                    }
                    unset($row);
                }
                if (in_array($name, ['identity_providers', 'sign_in_rules', 'sign_in_rule_domains'], true)) {
                    $flag = $name === 'sign_in_rule_domains' ? 'alias' : 'enabled';
                    foreach ($rows as &$row) {
                        $row[$flag] = (bool) $row[$flag] ? '1' : '0';
                    }
                    unset($row);
                }
                if ($name === 'sign_in_rules') {
                    foreach ($rows as &$row) {
                        // The previous release may still have stored `optional` after the migration.
                        $row['mode'] = SignInRule::currentMode((string) $row['mode']);
                        $row['automatic_linking'] = (bool) $row['automatic_linking'] ? '1' : '0';
                    }
                    unset($row);
                }
                if ($name === 'access_groups') {
                    foreach ($rows as &$row) {
                        // Drivers return a boolean column as bool, int or string; carry one form.
                        $row['auto_join'] = (bool) $row['auto_join'] ? '1' : '0';
                    }
                    unset($row);
                }
                foreach (self::FLAGS[$name] ?? [] as $flag) {
                    foreach ($rows as &$row) {
                        $row[$flag] = (bool) $row[$flag] ? '1' : '0';
                    }
                    unset($row);
                }
                if (in_array('id', $columns, true) && $name !== 'oauth_clients') {
                    $floors[$name] = $sequence->next($table);
                }
                $tables[$name] = array_map(DirectoryArchive::packRow(...), $rows);
            }
            $floors['users'] = max($floors['users'], (int) $db->table('identity_tombstones')->max('subject') + 1);

            return [
                'source_issuer' => (string) config('auth-manager.issuer'),
                'source_rp_id' => $this->effectiveRpId(),
                'assurance' => [
                    'code_after_password' => (bool) config('auth-manager.sign_in.code_after_password'),
                    'code_only' => (bool) config('auth-manager.sign_in.code_only'),
                    'trusted_devices' => (bool) config('auth-manager.sign_in.trusted_devices'),
                    'passkey_user_verification' => (string) config('bherila-auth.passkeys.user_verification', 'preferred'),
                ],
                'sequence_floors' => $floors,
                'tables' => $tables,
            ];
        });
    }

    /** @param array<string, mixed> $payload @return array<string, int> */
    public function import(string $checksum, array $payload, bool $apply, bool $skipIncompatiblePasskeys = false, bool $resetIncompatiblePasswords = false): array
    {
        $db = $this->connection();
        $receipt = $db->table('directory_imports')->where('checksum', $checksum)->first();
        if ($receipt !== null) {
            $report = json_decode($receipt->report, true, 32, JSON_THROW_ON_ERROR);
            $report['already_imported'] = 1;

            return $report;
        }
        $tables = $this->validated($payload, $db);
        $incompatible = 0;
        $targetRp = $this->effectiveRpId();
        $targetHost = trim(strtolower((string) parse_url((string) config('app.url'), PHP_URL_HOST)), '[]');
        $rpHost = strtolower($targetRp);
        $isIp = filter_var($targetHost, FILTER_VALIDATE_IP) !== false || filter_var($rpHost, FILTER_VALIDATE_IP) !== false;
        $rpIsWithinTargetOrigin = $rpHost !== '' && ($targetHost === $rpHost || (! $isIp && str_ends_with($targetHost, '.'.$rpHost)));
        foreach ($tables['passkeys'] as $index => $row) {
            $rp = $row['rp_id'] ?? $payload['source_rp_id'];
            if (! $rpIsWithinTargetOrigin || $rp !== $targetRp || $payload['source_rp_id'] !== $targetRp) {
                $incompatible++;
                unset($tables['passkeys'][$index]);
            }
        }
        if ($incompatible > 0 && ! $skipIncompatiblePasskeys) {
            throw new InvalidArgumentException("{$incompatible} passkeys cannot be used with the target RP ID. Nothing was written; use --skip-incompatible-passkeys to omit them explicitly.");
        }
        $assurance = $payload['assurance'];
        $verificationRanks = ['discouraged' => 0, 'preferred' => 1, 'required' => 2];
        $targetVerification = $verificationRanks[(string) config('bherila-auth.passkeys.user_verification', 'preferred')] ?? -1;
        if (($assurance['code_after_password'] && ! config('auth-manager.sign_in.code_after_password'))
            || (! $assurance['code_only'] && config('auth-manager.sign_in.code_only'))
            || (! $assurance['trusted_devices'] && config('auth-manager.sign_in.trusted_devices'))
            || ($tables['passkeys'] !== [] && $targetVerification < $verificationRanks[$assurance['passkey_user_verification']])) {
            throw new InvalidArgumentException('Target sign-in assurance is weaker than the source. Match or strengthen the source code-after-password, code-only, trusted-device and passkey user-verification settings before import.');
        }
        $reset = 0;
        foreach ($tables['users'] as &$user) {
            if (! $this->compatibleHash((string) $user['password'])) {
                $reset++;
                if ($resetIncompatiblePasswords && (int) $user['credential_version'] >= PHP_INT_MAX) {
                    throw new InvalidArgumentException('A credential generation cannot be advanced safely. Nothing was written.');
                }
                if ($apply && $resetIncompatiblePasswords) {
                    // Nobody knows this random credential: the operator must provide recovery.
                    $user['password'] = Hash::make(Str::random(64));
                    $user['credential_version'] = (string) ((int) $user['credential_version'] + 1);
                }
            }
        }
        unset($user);
        if ($reset > 0 && ! $resetIncompatiblePasswords) {
            throw new InvalidArgumentException("{$reset} password hashes are incompatible with the target hasher. Nothing was written; align the hasher or use --reset-incompatible-passwords and arrange recovery.");
        }
        $users = array_fill_keys(array_column($tables['users'], 'id'), true);
        $historicalOwners = count(array_filter($tables['oauth_clients'], static fn (array $client): bool => $client['owner_id'] !== null && ! isset($users[$client['owner_id']])));
        $report = ['already_imported' => 0, 'passkeys_omitted' => $incompatible, 'passwords_requiring_reset' => $reset, 'historical_client_owners' => $historicalOwners, 'verification_codes_excluded' => 1, 'runtime_keys_excluded' => 1];
        foreach ($tables as $name => $rows) {
            $report[$name] = count($rows);
        }
        $this->assertFresh($db);
        if (! $apply) {
            return $report;
        }

        // DDL commits implicitly on MariaDB. Raise every floor before data writes;
        // interrupted imports remain safe to retry on the still-empty directory.
        $sequence = new TableSequence($db);
        foreach ($payload['sequence_floors'] as $name => $floor) {
            $sequence->raiseTo($this->table($name), $floor);
        }

        return $db->transaction(function () use ($db, $tables, $checksum, $report): array {
            $this->assertFresh($db);
            // A fixed primary key serializes competing imports even when their
            // snapshots contain disjoint IDs under MariaDB repeatable-read.
            // Insert before rows so the losing transaction can never merge them.
            $db->table('directory_imports')->insert([
                'id' => 1,
                'checksum' => $checksum,
                'report' => json_encode($report, JSON_THROW_ON_ERROR),
                'created_at' => now(),
            ]);
            foreach ($tables as $name => $rows) {
                if ($name === 'users') {
                    // Derived here, never carried in the archive: the key is how this directory
                    // keeps one account per address (User::emailKey()).
                    $rows = array_map(static fn (array $row): array => $row + ['email_key' => User::emailKey((string) $row['email']), 'mailbox_key' => User::mailboxKey((string) $row['email'])], $rows);
                }
                foreach (array_chunk($rows, 100) as $chunk) {
                    $db->table($this->table($name))->insert($chunk);
                }
            }
            // An archive from before access lists were the only model still carries grants and
            // group links: move them onto lists, as the migration did for this directory.
            $upgrade = app(LegacyAccessUpgrade::class);
            if ($upgrade->pending()) {
                $report['access_lists_created'] = count($upgrade->run()['applications']);
            }
            // Its delegated-administration roles move onto those lists too.
            $roles = app(DelegatedRolesUpgrade::class);
            if ($roles->pending()) {
                $report['delegated_roles_moved'] = $roles->run()['people'];
            }

            // Keep the fixed receipt key reserved from the start, but save the final counts
            // before committing. A conversion failure must leave no receipt or imported rows.
            $db->table('directory_imports')->where('id', 1)->update([
                'report' => json_encode($report, JSON_THROW_ON_ERROR),
            ]);

            return $report;
        });
    }

    /** @param array<string, mixed> $payload @return array<string, list<array<string, string|null>>> */
    private function validated(array $payload, Connection $db): array
    {
        if (array_keys($payload) !== ['source_issuer', 'source_rp_id', 'assurance', 'sequence_floors', 'tables']
            || ! is_string($payload['source_issuer']) || ! is_string($payload['source_rp_id']) || $payload['source_rp_id'] === ''
            || ! is_array($payload['tables']) || array_keys($payload['tables']) !== array_keys(self::COLUMNS)
            || ! is_array($payload['sequence_floors'])) {
            throw new InvalidArgumentException('Directory archive has invalid metadata or table fields.');
        }
        if (! is_array($payload['assurance'])
            || array_keys($payload['assurance']) !== ['code_after_password', 'code_only', 'trusted_devices', 'passkey_user_verification']
            || ! is_bool($payload['assurance']['code_after_password']) || ! is_bool($payload['assurance']['code_only'])
            || ! is_bool($payload['assurance']['trusted_devices'])
            || ! in_array($payload['assurance']['passkey_user_verification'], ['required', 'preferred', 'discouraged'], true)) {
            throw new InvalidArgumentException('Directory archive has invalid sign-in assurance metadata.');
        }
        $sequence = new TableSequence($db);
        if (! $sequence->supported()) {
            throw new InvalidArgumentException('Directory copy supports SQLite, MySQL and MariaDB only.');
        }
        $tables = [];
        $expectedFloors = [];
        foreach (self::COLUMNS as $name => $columns) {
            $this->assertColumns($db, $this->table($name), $columns);
            if (! is_array($payload['tables'][$name]) || ! array_is_list($payload['tables'][$name])) {
                throw new InvalidArgumentException('Directory archive has an invalid row collection.');
            }
            $tables[$name] = [];
            foreach ($payload['tables'][$name] as $packed) {
                if ($name === 'users' && is_array($packed) && ! array_key_exists('password_removed_at', $packed)) {
                    $packed['password_removed_at'] = null; // Archives before password removal.
                }
                if ($name === 'users' && is_array($packed) && ! array_key_exists('locale', $packed)) {
                    $packed['locale'] = null; // Archives before languages.
                }
                if ($name === 'users' && is_array($packed) && ! array_key_exists('merged_into_id', $packed)) {
                    $packed['merged_into_id'] = null; // Archives before merged accounts.
                }
                if (! is_array($packed) || array_keys($packed) !== $columns) {
                    throw new InvalidArgumentException('Directory archive has unexpected row fields.');
                }
                $row = DirectoryArchive::unpackRow($packed);
                if ($name === 'oauth_clients') {
                    $row = $this->normalizeClient($row, true);
                }
                if ($name === 'access_groups' && ! in_array($row['auto_join'], ['0', '1'], true)) {
                    throw new InvalidArgumentException('Directory archive has an invalid group default-access flag.');
                }
                foreach (self::FLAGS[$name] ?? [] as $flag) {
                    if (! in_array($row[$flag], ['0', '1'], true)) {
                        throw new InvalidArgumentException("Directory archive has an invalid {$name} flag.");
                    }
                }
                foreach ($name === 'registered_applications' ? ['minimum_sign_in', 'minimum_sign_in_on_refresh'] : [] as $column) {
                    if (! in_array($row[$column], [null, ...array_keys(MinimumSignIn::LEVELS)], true)) {
                        throw new InvalidArgumentException('Directory archive has an invalid minimum sign-in.');
                    }
                }
                if ($name === 'application_access_entries') {
                    $this->assertAccessEntry($row);
                }
                if ($name === 'application_invite_codes' && (preg_match('/^[0-9a-f]{64}$/', (string) $row['code_hash']) !== 1
                    || ! ctype_digit((string) $row['max_uses']) || ! ctype_digit((string) $row['uses']) || strlen((string) $row['hint']) > 8)) {
                    throw new InvalidArgumentException('Directory archive has an invalid invite code.');
                }
                if ($name === 'application_invite_code_redemptions' && ($row['application_invite_code_id'] === null || $row['user_id'] === null || $row['redeemed_at'] === null)) {
                    throw new InvalidArgumentException('Directory archive has an invalid invite code redemption.');
                }
                if ($name === 'application_invite_allowances' && ! ctype_digit((string) $row['remaining'])) {
                    throw new InvalidArgumentException('Directory archive has an invalid invite allowance.');
                }
                if ($name === 'application_admissions' && ($row['source'] === null || $row['source'] === '' || strlen($row['source']) > 32 || $row['admitted_at'] === null)) {
                    throw new InvalidArgumentException('Directory archive has an invalid application admission.');
                }
                if ($name === 'access_invitations') {
                    $this->assertInvitationGroups($row, $payload['sequence_floors']['access_groups'] ?? null);
                }
                if ($name === 'users' && (! ctype_digit((string) $row['credential_version'])
                    || strlen((string) $row['credential_version']) > strlen((string) PHP_INT_MAX)
                    || (strlen((string) $row['credential_version']) === strlen((string) PHP_INT_MAX)
                        && strcmp((string) $row['credential_version'], (string) PHP_INT_MAX) > 0))) {
                    throw new InvalidArgumentException('A credential generation is outside the supported range.');
                }
                $tables[$name][] = $row;
            }
            if (in_array('id', $columns, true) && $name !== 'oauth_clients') {
                $expectedFloors[] = $name;
                $floor = $payload['sequence_floors'][$name] ?? null;
                if (! is_int($floor) || $floor < 1) {
                    throw new InvalidArgumentException('Directory archive has an invalid identifier floor.');
                }
                foreach ($tables[$name] as $row) {
                    if (! ctype_digit((string) $row['id']) || (int) $row['id'] < 1 || (int) $row['id'] >= $floor) {
                        throw new InvalidArgumentException('Directory archive identifier is outside its allocation floor.');
                    }
                }
            }
        }
        if (array_keys($payload['sequence_floors']) !== $expectedFloors) {
            throw new InvalidArgumentException('Directory archive has unexpected identifier floors.');
        }
        foreach ($tables['identity_tombstones'] as $row) {
            if (! ctype_digit((string) $row['subject']) || (int) $row['subject'] >= $payload['sequence_floors']['users']) {
                throw new InvalidArgumentException('Directory archive would reuse a tombstoned subject.');
            }
        }
        $this->assertSubjects($tables);
        $this->assertReferences($tables, $payload['sequence_floors']['users']);
        app(FederationArchive::class)->validate($tables);
        $this->assertGroupNesting($tables['access_group_nestings']);

        return $tables;
    }

    /**
     * An invitation names groups by id, and keeps the id of one deleted since. Such an id must be
     * below the allocation floor, so no group created later can take it and gain the person.
     *
     * @param  array<string, string|null>  $row
     */
    private function assertInvitationGroups(array $row, mixed $floor): void
    {
        $decode = static fn (?string $json): mixed => $json === null ? [] : json_decode($json, true, 8);
        $ids = $decode($row['access_group_ids']);
        $outcomes = $decode($row['groups_outcome']);
        $valid = is_array($ids) && array_is_list($ids)
            && array_filter($ids, static fn (mixed $id): bool => ! is_int($id) || $id < 1 || ! is_int($floor) || $id >= $floor) === []
            && is_array($outcomes) && array_is_list($outcomes)
            && array_filter($outcomes, static fn (mixed $group): bool => ! is_array($group) || ! is_int($group['id'] ?? null) || ! is_string($group['outcome'] ?? null)) === []
            && ($row['groups_chooser_credential_version'] === null || ctype_digit($row['groups_chooser_credential_version']));
        if (! $valid) {
            throw new InvalidArgumentException('Directory archive has invalid access groups on an invitation.');
        }
    }

    /**
     * Every subject is issued once. An account's subject is used by nobody else and was held by no
     * deleted identity, except its own tombstone while the deleted account awaits purge. An
     * all-digit subject is only ever the holder's own id, so an id allocated later can never
     * produce it again. The target is fresh (assertFresh), so the archive is all there is to check.
     *
     * @param  array<string, list<array<string, string|null>>>  $tables
     */
    private function assertSubjects(array $tables): void
    {
        $retired = [];
        foreach ($tables['identity_tombstones'] as $row) {
            $subject = $row['provider_subject'];
            if (! ProviderSubjects::valid($subject) || (ProviderSubjects::numeric($subject) && $subject !== (string) $row['subject'])
                || isset($retired[$subject])) {
                throw new InvalidArgumentException('Directory archive has an invalid or repeated tombstoned subject.');
            }
            $retired[$subject] = (string) $row['subject'];
        }
        $issued = [];
        foreach ($tables['users'] as $row) {
            $subject = $row['subject'];
            if (! ProviderSubjects::valid($subject) || (ProviderSubjects::numeric($subject) && $subject !== (string) $row['id'])) {
                throw new InvalidArgumentException('Directory archive has an invalid subject.');
            }
            $ownTombstone = isset($retired[$subject]) && $retired[$subject] === (string) $row['id'] && $row['deleted_at'] !== null;
            if (isset($issued[$subject]) || (isset($retired[$subject]) && ! $ownTombstone)) {
                throw new InvalidArgumentException('Directory archive would issue a subject that is already in use or was held by a deleted identity.');
            }
            $issued[$subject] = true;
        }
    }

    /** @param array<string, mixed> $row @return array<string, mixed> */
    private function normalizeClient(array $row, bool $import): array
    {
        if (! in_array($row['provider'], [null, 'users', Mount::EMBEDDED_USER_PROVIDER], true)
            || ! in_array($row['owner_type'], [null, User::class], true)) {
            throw new InvalidArgumentException('A client belongs to a foreign user provider or owner model; it cannot be copied safely.');
        }
        if ($row['secret'] !== null && (($import && ! $this->compatibleHash((string) $row['secret']))
            || (password_get_info((string) $row['secret'])['algoName'] ?? 'unknown') === 'unknown')) {
            throw new InvalidArgumentException('A client secret is not a compatible portable hash; align the target hasher or rotate it before copying.');
        }
        $row['provider'] = $row['provider'] === null ? null : ($import && Mount::embedded() ? Mount::EMBEDDED_USER_PROVIDER : 'users');

        return $row;
    }

    private function assertFresh(Connection $db): void
    {
        foreach ([...array_keys(self::COLUMNS), 'directory_imports', 'oauth_auth_codes', 'oauth_access_tokens', 'oauth_refresh_tokens', 'oauth_device_codes', 'sessions', 'trusted_devices', 'password_reset_tokens', 'invitation_acceptance_codes', 'outbound_mail_messages', 'provider_impersonations'] as $name) {
            if ($db->table($this->table($name))->exists()) {
                throw new InvalidArgumentException('The target directory is not fresh. No existing identity, client or credential may be adopted.');
            }
        }
    }

    private function compatibleHash(string $hash): bool
    {
        $algorithm = password_get_info($hash)['algoName'] ?? 'unknown';
        if ($algorithm === 'unknown') {
            return false;
        }
        $driver = (string) config('hashing.driver', 'bcrypt');
        $options = $driver === 'argon2id' ? 'argon' : $driver;
        if (! config('hashing.'.$options.'.verify', true)) {
            return true;
        }

        return $algorithm === match ($driver) {
            'bcrypt' => 'bcrypt',
            'argon' => 'argon2i',
            'argon2id' => 'argon2id',
            default => null,
        };
    }

    /** @param array<string, list<array<string, string|null>>> $tables */
    private function assertReferences(array $tables, int $userFloor): void
    {
        $ids = [];
        foreach ($tables as $name => $rows) {
            $seen = [];
            foreach ($rows as $row) {
                $key = isset($row['id']) ? $row['id'] : $row['oauth_client_id'].'/'.$row['subject'];
                if (isset($seen[$key])) {
                    throw new InvalidArgumentException('Directory archive repeats a primary identifier.');
                }
                $seen[$key] = true;
            }
            $ids[$name] = $seen;
        }
        $emails = [];
        foreach ($tables['users'] as $user) {
            $email = User::emailKey((string) $user['email']);
            if ($email === '' || isset($emails[$email])) {
                throw new InvalidArgumentException('Directory archive contains conflicting identity addresses.');
            }
            $emails[$email] = true;
        }
        foreach ($tables['oauth_clients'] as $client) {
            $owner = $client['owner_id'];
            if ($owner === null) {
                continue;
            }
            // Purging a person intentionally leaves their owned clients. Keep
            // the historical ownership marker: clearing it would make Passport
            // treat a formerly third-party client as trusted first-party.
            if ($client['owner_type'] !== User::class || ! ctype_digit($owner)
                || (int) $owner < 1 || (int) $owner >= $userFloor) {
                throw new InvalidArgumentException('A client ownership identifier is outside the allocated directory subject range.');
            }
        }
        $references = [
            'passkeys' => ['user_id' => 'users'],
            'oauth_client_grants' => ['subject' => 'users', 'oauth_client_id' => 'oauth_clients'],
            'access_group_members' => ['access_group_id' => 'access_groups', 'subject' => 'users'],
            'access_group_clients' => ['access_group_id' => 'access_groups', 'oauth_client_id' => 'oauth_clients'],
            'access_group_opt_outs' => ['access_group_id' => 'access_groups', 'subject' => 'users'],
            'access_group_nestings' => ['access_group_id' => 'access_groups', 'member_group_id' => 'access_groups'],
            'registered_application_clients' => ['registered_application_id' => 'registered_applications', 'oauth_client_id' => 'oauth_clients'],
            'application_access_entries' => ['registered_application_id' => 'registered_applications', 'access_group_id' => 'access_groups', 'subject' => 'users', 'created_by' => 'users'],
            'application_admissions' => ['registered_application_id' => 'registered_applications', 'subject' => 'users', 'invited_by' => 'users'],
            'application_invite_allowances' => ['registered_application_id' => 'registered_applications', 'subject' => 'users', 'issued_by' => 'users'],
            'application_invite_codes' => ['registered_application_id' => 'registered_applications', 'owner' => 'users', 'revoked_by' => 'users', 'created_by' => 'users', 'allowance_subject' => 'users'],
            'application_invite_code_redemptions' => ['application_invite_code_id' => 'application_invite_codes', 'user_id' => 'users'],
            'access_invitations' => ['inviter_id' => 'users', 'groups_chosen_by' => 'users', 'revoked_by' => 'users', 'accepted_user_id' => 'users', 'requesting_client_id' => 'oauth_clients', 'invite_code_id' => 'application_invite_codes', 'allowance_subject' => 'users'],
            'identity_tombstone_clients' => ['identity_tombstone_id' => 'identity_tombstones'],
            'sign_in_rules' => ['identity_provider_id' => 'identity_providers'],
            'sign_in_rule_domains' => ['sign_in_rule_id' => 'sign_in_rules'],
            'linked_identities' => ['identity_provider_id' => 'identity_providers', 'user_id' => 'users'],
            'emergency_access_designations' => ['user_id' => 'users', 'designated_by' => 'users'],
            'users' => ['merged_into_id' => 'users'],
            'identity_merges' => ['user_id' => 'users', 'into_user_id' => 'users'],
            'identity_merge_clients' => ['identity_merge_id' => 'identity_merges'],
        ];
        foreach ($references as $table => $columns) {
            foreach ($tables[$table] as $row) {
                foreach ($columns as $column => $parent) {
                    if ($row[$column] !== null && ! isset($ids[$parent][$row[$column]])) {
                        throw new InvalidArgumentException('Directory archive has a missing referenced identity, client or application.');
                    }
                }
            }
        }
    }

    /**
     * Groups nest the way the provider lets them: never inside themselves and never in a loop, so
     * every membership and grant still resolves to a finite set.
     *
     * @param  list<array<string, string|null>>  $rows
     */
    private function assertGroupNesting(array $rows): void
    {
        $pairs = [];
        $seen = [];
        foreach ($rows as $row) {
            $key = $row['access_group_id'].'/'.$row['member_group_id'];
            if ($row['access_group_id'] === null || $row['member_group_id'] === null || isset($seen[$key])) {
                throw new InvalidArgumentException('Directory archive has an invalid group nesting.');
            }
            $seen[$key] = true;
            $pairs[] = [(int) $row['access_group_id'], (int) $row['member_group_id']];
        }
        if (AccessGroupHierarchy::hasCycle($pairs)) {
            throw new InvalidArgumentException('Directory archive nests groups in a loop.');
        }
    }

    /**
     * An entry's principal, key and effect must agree, exactly as the provider writes them: a
     * copied list must decide access the way the source's did.
     *
     * @param  array<string, string|null>  $row
     */
    private function assertAccessEntry(array $row): void
    {
        $principal = $row['principal'];
        $valid = in_array($row['verb'], ApplicationAccessEntry::VERBS, true)
            && in_array($principal, ApplicationAccessEntry::PRINCIPALS, true)
            && ApplicationAccessEntry::principalMayHold($principal, $row['verb'], $row['effect'])
            && in_array($row['effect'], ApplicationAccessEntry::EFFECTS, true)
            && in_array($row['source'], ApplicationAccessEntry::SOURCES, true)
            && ($principal === ApplicationAccessEntry::PRINCIPAL_GROUP) === ($row['access_group_id'] !== null)
            && ($principal === ApplicationAccessEntry::PRINCIPAL_PERSON) === ($row['subject'] !== null)
            && ! (in_array($principal, ApplicationAccessEntry::ALLOW_ONLY_PRINCIPALS, true) && $row['effect'] === ApplicationAccessEntry::EFFECT_DENY)
            && ($row['access_group_id'] === null || ctype_digit($row['access_group_id']))
            && ($row['subject'] === null || ctype_digit($row['subject']))
            && $row['principal_key'] === ApplicationAccessEntry::keyFor($principal,
                $row['access_group_id'] === null ? null : (int) $row['access_group_id'],
                $row['subject'] === null ? null : (int) $row['subject']);
        if (! $valid) {
            throw new InvalidArgumentException('Directory archive has an invalid application access entry.');
        }
    }

    private function assertColumns(Connection $db, string $table, array $columns): void
    {
        if (array_diff($columns, $db->getSchemaBuilder()->getColumnListing($table)) !== []) {
            throw new InvalidArgumentException('The directory schema is incompatible; apply the reviewed migrations first.');
        }
    }

    private function table(string $name): string
    {
        return $name === 'passkeys' ? (string) config('bherila-auth.passkeys.table', 'webauthn_credentials') : $name;
    }

    private function effectiveRpId(): string
    {
        return (string) (config('bherila-auth.passkeys.rp_id') ?: parse_url((string) config('app.url'), PHP_URL_HOST));
    }

    private function connection(): Connection
    {
        $db = DB::connection();
        if (config('passport.connection') !== null && DB::connection(config('passport.connection')) !== $db) {
            throw new InvalidArgumentException('Directory copy requires the provider and Passport to use the same connection.');
        }

        return $db;
    }
}
