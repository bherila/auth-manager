<?php

namespace BWH\AuthManager\Services\HostIdentityImport;

use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\IdentityCopy\TableSequence;
use BWH\AuthManager\Support\EmailAddressMatch;
use BWH\AuthManager\Support\Mount;
use BWH\AuthManager\Support\ProviderSubjects;
use Illuminate\Database\Connection;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Validator;
use InvalidArgumentException;
use RuntimeException;

/**
 * Moves a host's own local accounts (passwords, verified addresses and, when chosen, passkeys)
 * into the embedded provider in the same physical database, keeping every subject equal to the
 * host's account id.
 *
 * Only locally owned identities are copied. For each account the provider identity, its
 * credentials, the coarse client grant, the host's (provider, subject) binding, an audit entry
 * and the host's ownership checkpoint are committed together, on one PDO. The host's tables are
 * described by auth-manager-embedded.host_import (HostImportSettings). See
 * docs/host-identity-import.md.
 */
class HostIdentityImport
{
    /** Columns the host's ownership ledger must have. */
    public const LEDGER_COLUMNS = ['user_id', 'provider', 'subject', 'client_id', 'target_fingerprint', 'source_fingerprint', 'passkeys_copied', 'created_at', 'updated_at'];

    private HostImportSettings $settings;

    private Connection $host;

    private Connection $provider;

    private string $providerName;

    private string $clientId;

    private string $targetFingerprint;

    private string $targetPasskeys;

    private string $targetAudit;

    public function __construct(private readonly EmbeddedContext $context) {}

    /**
     * @param  list<int>  $ids
     * @return array{apply: bool, next_subject_floor: int, sequence_raised: bool, failed: bool, accounts: list<array{user_id: int, status: string, reason: string, passkeys: int, disabled_reasons: list<string>}>}
     */
    public function run(bool $apply, array $ids = [], bool $copyPasskeys = false, bool $leavePasskeys = false, ?string $rpId = null, ?string $origin = null): array
    {
        // Entered here as well as on CommandStarting; entries nest. Host values are read
        // through EmbeddedContext::hostConfig() and hostConnection().
        return $this->context->run(fn (): array => $this->import($apply, $ids, $copyPasskeys, $leavePasskeys, $rpId, $origin));
    }

    /**
     * @param  list<int>  $ids
     * @return array{apply: bool, next_subject_floor: int, sequence_raised: bool, failed: bool, accounts: list<array{user_id: int, status: string, reason: string, passkeys: int, disabled_reasons: list<string>}>}
     */
    private function import(bool $apply, array $ids, bool $copyPasskeys, bool $leavePasskeys, ?string $rpId, ?string $origin): array
    {
        $this->settings = HostImportSettings::resolve($this->context);
        foreach ($this->settings->requiredHostConfig as $key => $expected) {
            if ($this->context->hostConfig((string) $key) !== $expected) {
                throw new RuntimeException(sprintf(
                    'Stage the host for the embedded provider first: host configuration [%s] must be %s (auth-manager-embedded.host_import.required_host_config). Public sign-in must remain closed during the import.',
                    $key, json_encode($expected, JSON_UNESCAPED_SLASHES),
                ));
            }
        }
        if ($copyPasskeys && $leavePasskeys) {
            throw new RuntimeException('Choose either --copy-passkeys or --leave-passkeys, never both.');
        }
        try {
            $this->host = DB::connection($this->settings->connection);
            $this->provider = DB::connection(Mount::EMBEDDED_CONNECTION);
        } catch (InvalidArgumentException) {
            throw new RuntimeException('Host identity import is not configured: the host connection ['.$this->settings->connection.'] does not exist.');
        }
        $this->assertSameDatabase();

        $previousPdo = $this->provider->getRawPdo();
        $previousReadPdo = $this->provider->getRawReadPdo();
        // One PDO makes provider rows, the host's ledger, and bindings one commit.
        // No provider-side service that opens a second transaction is used below.
        $this->provider->setPdo($this->host->getPdo());
        $this->provider->setReadPdo($this->host->getPdo());

        try {
            $this->preflight();
            $table = $this->settings->table;
            $idColumn = (string) $this->settings->column('id');
            $query = $this->host->table($table)->orderBy($idColumn);
            if ($ids !== []) {
                $query->whereIn($idColumn, $ids);
                if ($query->count() !== count($ids)) {
                    throw new RuntimeException('One or more selected local account IDs do not exist; nothing was migrated.');
                }
            }

            // Include unselected, soft-deleted and formerly allocated source subjects.
            $floor = (new TableSequence($this->host))->next($table, $idColumn);
            $sequence = new TableSequence($this->provider);
            // MySQL AUTO_INCREMENT reservation is DDL: deliberately before account transactions.
            $raised = $apply && $sequence->raiseTo('users', $floor);
            $accounts = [];
            foreach ($query->lazyById(100, $idColumn) as $row) {
                $id = (int) $row->{$idColumn};
                try {
                    $inspect = fn (): array => $this->account($id, $apply, $copyPasskeys, $leavePasskeys, $rpId, $origin);
                    $accounts[] = $apply ? $this->host->transaction($inspect, 3) : $inspect();
                } catch (QueryException) {
                    // No SQL, credential bindings, addresses or driver messages in reports.
                    $accounts[] = $this->result($id, 'conflict', 'database_conflict');
                }
            }

            return [
                'apply' => $apply,
                'next_subject_floor' => $floor,
                'sequence_raised' => $raised,
                'failed' => collect($accounts)->contains(static fn (array $row): bool => in_array($row['status'], ['conflict', 'unsupported'], true)),
                'accounts' => $accounts,
            ];
        } catch (QueryException) {
            throw new RuntimeException('The migration could not inspect the required schema or reserve subjects. Check the isolated provider setup; no query details are printed.');
        } finally {
            $this->provider->setPdo($previousPdo);
            $this->provider->setReadPdo($previousReadPdo);
        }
    }

    private function assertSameDatabase(): void
    {
        if (! in_array($this->host->getDriverName(), ['sqlite', 'mysql', 'mariadb'], true)
            || $this->host->getDriverName() !== $this->provider->getDriverName()
            || $this->host->getDatabaseName() !== $this->provider->getDatabaseName()
            || $this->host->getName() === $this->provider->getName()
            || $this->host->getTablePrefix() === $this->provider->getTablePrefix()) {
            throw new RuntimeException('Local migration requires distinct host/provider tables in the same physical database. Separate databases are not supported.');
        }
        foreach (['host', 'port', 'username', 'password', 'unix_socket', 'url'] as $key) {
            if ((string) $this->host->getConfig($key) !== (string) $this->provider->getConfig($key)) {
                throw new RuntimeException('The embedded connection must use the same physical database and credentials as the host.');
            }
        }
        if ($this->host->transactionLevel() !== 0 || $this->provider->transactionLevel() !== 0
            || $this->host->getConfig('read') || $this->host->getConfig('write')
            || $this->provider->getConfig('read') || $this->provider->getConfig('write')) {
            throw new RuntimeException('Run local migration outside an existing transaction, without read/write connection splitting.');
        }
    }

    private function preflight(): void
    {
        if (config('auth-manager.sign_in.code_after_password') !== true || config('auth-manager.sign_in.code_only') !== false) {
            throw new RuntimeException('Preserve local sign-in assurance: set AUTH_MANAGER_REQUIRE_CODE_AFTER_PASSWORD=true and AUTH_MANAGER_ALLOW_CODE_ONLY_SIGN_IN=false before planning or applying migration.');
        }
        // The host's relying-party client, not the provider's own bherila-auth overlay.
        $this->providerName = (string) $this->context->hostConfig('bherila-auth.oauth_client.provider');
        $this->clientId = (string) $this->context->hostConfig('bherila-auth.oauth_client.client_id');
        $issuer = (string) config('auth-manager.issuer');
        if ($this->providerName === '' || strlen($this->providerName) > 64 || $this->clientId === ''
            || rtrim((string) $this->context->hostConfig('bherila-auth.oauth_client.base_url'), '/') !== $issuer) {
            throw new RuntimeException('Configure the embedded issuer, a stable OAUTH_PROVIDER and this installation\'s OAUTH_CLIENT_ID before migration.');
        }
        $client = $this->provider->table('oauth_clients')->where('id', $this->clientId)->where('revoked', false)->first();
        $secret = $this->context->hostConfig('bherila-auth.oauth_client.client_secret');
        $secretValid = false;
        if ($client !== null && is_string($secret) && $secret !== '' && is_string($client->secret) && $client->secret !== '') {
            try {
                // Match Passport's configured verifier, including its algorithm policy.
                $secretValid = app('hash')->check($secret, $client->secret);
            } catch (RuntimeException) {
                // An incompatible hash is a refused client, never a secret-bearing diagnostic.
            }
        }
        $grants = $client === null ? null : json_decode((string) $client->grant_types, true);
        $callbacks = $client === null ? null : json_decode((string) $client->redirect_uris, true);
        if ($client === null || ! $secretValid || ! in_array($client->provider, [null, Mount::EMBEDDED_USER_PROVIDER], true)
            || ! is_array($grants) || ! in_array('authorization_code', $grants, true)
            || ! is_array($callbacks) || ! in_array((string) $this->context->hostConfig('bherila-auth.oauth_client.redirect_uri'), $callbacks, true)) {
            throw new RuntimeException('The configured provider client must be active and confidential, verify OAUTH_CLIENT_SECRET, use the embedded user provider and allow authorization-code sign-in with this installation\'s exact callback.');
        }

        $schema = $this->host->getSchemaBuilder();
        if (! $schema->hasTable($this->settings->ledgerTable)
            || array_diff(self::LEDGER_COLUMNS, $schema->getColumnListing($this->settings->ledgerTable)) !== []) {
            throw new RuntimeException('Apply the host migrations before planning local identities: the ownership ledger ['.$this->settings->ledgerTable.'] is missing or incomplete (docs/host-identity-import.md).');
        }
        $this->assertHostColumns($this->settings->table, array_values(array_filter($this->settings->columns)), 'accounts');
        if ($this->settings->passkeyTable !== null) {
            $this->assertHostColumns($this->settings->passkeyTable, array_values((array) $this->settings->passkeyColumns), 'passkey');
        }

        $overlay = (array) config('auth-manager-embedded.overlay.bherila-auth');
        $this->targetPasskeys = (string) data_get($overlay, 'passkeys.table');
        $this->targetAudit = (string) data_get($overlay, 'audit.table');
        foreach ([$this->targetPasskeys, $this->targetAudit] as $table) {
            if (preg_match('/\A[a-zA-Z_][a-zA-Z0-9_]*\z/', $table) !== 1) {
                throw new RuntimeException('The configured credential tables are not supported by local migration.');
            }
        }
        $this->targetFingerprint = hash('sha256', json_encode([
            $this->providerName, $issuer, $this->clientId,
            $this->provider->getDriverName(), $this->provider->getDatabaseName(), $this->provider->getTablePrefix(),
        ], JSON_THROW_ON_ERROR));
    }

    /** @param list<string> $columns */
    private function assertHostColumns(string $table, array $columns, string $purpose): void
    {
        $schema = $this->host->getSchemaBuilder();
        if (! $schema->hasTable($table)) {
            throw new RuntimeException("Host identity import is not configured: the host {$purpose} table [{$table}] does not exist.");
        }
        $missing = array_diff($columns, $schema->getColumnListing($table));
        if ($missing !== []) {
            throw new RuntimeException("Host identity import is not configured: the host {$purpose} table [{$table}] has no column [".implode('], [', $missing).'] (auth-manager-embedded.host_import).');
        }
    }

    /** @return array{user_id: int, status: string, reason: string, passkeys: int, disabled_reasons: list<string>} */
    private function account(int $id, bool $apply, bool $copyPasskeys, bool $leavePasskeys, ?string $rpId, ?string $origin): array
    {
        $row = $this->host->table($this->settings->table)->where((string) $this->settings->column('id'), $id)
            ->when($apply, static fn ($query) => $query->lockForUpdate())->first();
        if ($row === null) {
            return $this->result($id, 'conflict', 'source_disappeared');
        }
        $user = (array) $row;
        // Provider sign-in has no local forced-password-change gate.
        // Do not turn an incomplete local credential reset into a usable provider login.
        if ((bool) $this->value($user, 'password_change_required')) {
            return $this->result($id, 'unsupported', 'local_password_change_required');
        }
        $passkeys = $this->sourcePasskeys($id, $apply);
        $disabled = $this->disabledReasons($user);
        $fingerprint = hash('sha256', json_encode([
            $id, $this->value($user, 'name'), $this->value($user, 'email'), $this->value($user, 'password'), $disabled, $passkeys,
        ], JSON_THROW_ON_ERROR));
        $boundProvider = $this->value($user, 'provider');
        $boundSubject = $this->value($user, 'subject');
        $ledger = $this->host->table($this->settings->ledgerTable)->where('user_id', $id)->first();
        if ($ledger !== null) {
            $matches = $ledger->provider === $this->providerName && $ledger->subject === (string) $id
                && $ledger->client_id === $this->clientId && $ledger->target_fingerprint === $this->targetFingerprint
                && $ledger->source_fingerprint === $fingerprint
                && $boundProvider === $ledger->provider && $boundSubject === $ledger->subject
                && $this->provider->table('users')->where('id', $id)->exists();

            return $this->result($id, $matches ? 'unchanged' : 'conflict', $matches ? 'checkpoint_verified' : 'checkpoint_mismatch', (int) $ledger->passkeys_copied, $disabled);
        }
        if ($boundProvider !== null || $boundSubject !== null) {
            return $this->result($id, 'conflict', 'binding_without_checkpoint');
        }
        if ($this->provider->table('users')->where('id', $id)->orWhere('subject', (string) $id)->exists()) {
            return $this->result($id, 'conflict', 'provider_subject_occupied');
        }
        // A subject a deleted provider identity held is never issued again.
        if (app(ProviderSubjects::class)->retired((string) $id, $this->provider)) {
            return $this->result($id, 'conflict', 'provider_subject_retired');
        }
        $email = $this->value($user, 'email');
        $name = $this->value($user, 'name');
        if (Validator::make(['email' => $email, 'name' => $name], [
            'email' => ['required', 'email:rfc', 'max:255'], 'name' => ['required', 'string', 'max:255'],
        ])->fails()) {
            return $this->result($id, 'unsupported', 'invalid_profile');
        }
        [$sql, $bindings] = EmailAddressMatch::predicate($this->host, (string) $this->settings->column('email'), (string) $email);
        if (User::constrainToEmailKey($this->provider->table('users'), (string) $email)->exists()
            || $this->host->table($this->settings->table)->whereRaw($sql, $bindings)->count() !== 1) {
            return $this->result($id, 'conflict', 'email_occupied_or_ambiguous');
        }
        $algorithm = match (config('hashing.driver', 'bcrypt')) {
            'bcrypt' => 'bcrypt', 'argon' => 'argon2i', 'argon2id' => 'argon2id', default => null,
        };
        if ($algorithm === null || (password_get_info((string) $this->value($user, 'password'))['algoName'] ?? null) !== $algorithm) {
            return $this->result($id, 'unsupported', 'password_reset_required');
        }
        $normalized = array_map($this->normalizedPasskey(...), $passkeys);
        $reason = $this->passkeyProblem($normalized, $copyPasskeys, $leavePasskeys, $rpId, $origin);
        if ($reason !== null) {
            return $this->result($id, 'unsupported', $reason);
        }
        $count = $copyPasskeys ? count($passkeys) : 0;
        if (! $apply) {
            return $this->result($id, $disabled === [] ? 'ready' : 'ready_disabled', $passkeys !== [] && $leavePasskeys ? 'passkeys_left_local' : 'new_identity', $count, $disabled);
        }

        $this->write($id, $user, $copyPasskeys ? $normalized : [], $fingerprint, $disabled);

        return $this->result($id, $disabled === [] ? 'migrated' : 'migrated_disabled', $passkeys !== [] && $leavePasskeys ? 'passkeys_left_local' : 'created_and_bound', $count, $disabled);
    }

    /**
     * The host value of a configured column; null when the host has no such column.
     *
     * @param  array<string, mixed>  $user
     */
    private function value(array $user, string $purpose): mixed
    {
        $column = $this->settings->column($purpose);

        return $column === null ? null : ($user[$column] ?? null);
    }

    /**
     * The account's passkeys exactly as the host stores them, which its fingerprint covers.
     *
     * @return list<array<string, mixed>>
     */
    private function sourcePasskeys(int $id, bool $apply): array
    {
        $columns = $this->settings->passkeyColumns;
        if ($this->settings->passkeyTable === null || $columns === null) {
            return [];
        }

        return array_values($this->host->table($this->settings->passkeyTable)->where($columns['user_id'], $id)->orderBy($columns['id'])
            ->when($apply, static fn ($query) => $query->lockForUpdate())
            ->get()->map(static fn (object $row): array => (array) $row)->all());
    }

    /**
     * A host passkey under the provider's column names. Unmapped columns keep their names.
     *
     * @param  array<string, mixed>  $row
     * @return array<string, mixed>
     */
    private function normalizedPasskey(array $row): array
    {
        $map = (array) $this->settings->passkeyColumns;
        $normalized = array_diff_key($row, array_flip($map));
        foreach ($map as $target => $source) {
            if (array_key_exists($source, $row)) {
                $normalized[$target] = $row[$source];
            }
        }

        return $normalized;
    }

    /**
     * @param  array<string, mixed>  $user
     * @return list<string>
     */
    private function disabledReasons(array $user): array
    {
        return array_keys(array_filter([
            'disabled' => (bool) $this->value($user, 'disabled'),
            'deleted' => $this->value($user, 'deleted_at') !== null,
        ]));
    }

    /** @param list<array<string, mixed>> $passkeys */
    private function passkeyProblem(array $passkeys, bool $copy, bool $leave, ?string $rpId, ?string $origin): ?string
    {
        if ($passkeys === [] || $leave) {
            return null;
        }
        if (! $copy) {
            return 'passkey_decision_required';
        }
        $appUrl = rtrim((string) config('app.url'), '/');
        $parts = parse_url($appUrl);
        $host = $parts['host'] ?? '';
        $secure = ($parts['scheme'] ?? '') === 'https'
            || (app()->environment(['local', 'testing']) && in_array($host, ['localhost', '127.0.0.1', '::1'], true));
        $hostRp = $this->context->hostConfig('bherila-auth.passkeys.rp_id') ?: $host;
        $providerRp = config('auth-manager-embedded.overlay.bherila-auth.passkeys.rp_id') ?: $host;
        $verification = ['discouraged' => 0, 'preferred' => 1, 'required' => 2];
        $hostVerification = $verification[$this->context->hostConfig('bherila-auth.passkeys.user_verification', 'preferred')] ?? null;
        $providerVerification = $verification[config('auth-manager-embedded.overlay.bherila-auth.passkeys.user_verification', 'preferred')] ?? null;
        $hostOrigins = array_unique([$appUrl, ...(array) $this->context->hostConfig('bherila-auth.passkeys.allowed_origins', [])]);
        $providerOrigins = array_unique([$appUrl, ...(array) config('auth-manager-embedded.overlay.bherila-auth.passkeys.allowed_origins', [])]);
        if (! $secure || isset($parts['path']) || $origin !== $appUrl || $rpId === null || $rpId !== $hostRp || $rpId !== $providerRp
            || ($rpId !== $host && (filter_var($host, FILTER_VALIDATE_IP) !== false
                || filter_var($rpId, FILTER_VALIDATE_IP) !== false || ! str_ends_with($host, '.'.$rpId)))
            || $hostVerification === null || $providerVerification === null || $providerVerification < $hostVerification
            || array_diff($providerOrigins, $hostOrigins) !== []) {
            return 'passkey_origin_or_rp_incompatible';
        }
        if (array_diff(['user_id', 'credential_id', 'credential_id_hash', 'public_key', 'counter', 'rp_id', 'transports'],
            $this->provider->getSchemaBuilder()->getColumnListing($this->targetPasskeys)) !== []) {
            return 'passkey_schema_incompatible';
        }
        foreach ($passkeys as $key) {
            if (($key['rp_id'] ?? null) !== $rpId || ! is_string($key['credential_id'] ?? null)
                || $key['credential_id'] === '' || ! is_string($key['public_key'] ?? null) || $key['public_key'] === ''
                || ! is_numeric($key['counter'] ?? null) || $key['counter'] < 0
                || base64_decode($key['public_key'], true) === false
                || ($key['credential_id_hash'] ?? null) !== hash('sha256', $key['credential_id'])) {
                return 'passkey_record_incompatible';
            }
            if ($this->provider->table($this->targetPasskeys)->where('credential_id_hash', $key['credential_id_hash'])->exists()) {
                return 'passkey_already_at_provider';
            }
        }

        return null;
    }

    /**
     * @param  array<string, mixed>  $user
     * @param  list<array<string, mixed>>  $passkeys  under the provider's column names
     * @param  list<string>  $disabled
     */
    private function write(int $id, array $user, array $passkeys, string $fingerprint, array $disabled): void
    {
        $now = now();
        // Raw insert intentionally preserves the hash byte-for-byte: no hashed casts. The
        // subject is the host's id: auth-laravel derives WebAuthn user handles from it.
        $this->provider->table('users')->insert([
            'id' => $id, 'subject' => (string) $id,
            'name' => $this->value($user, 'name'), 'email' => $this->value($user, 'email'),
            'email_key' => User::emailKey((string) $this->value($user, 'email')),
            'mailbox_key' => User::mailboxKey((string) $this->value($user, 'email')),
            'email_verified_at' => $this->value($user, 'email_verified_at'),
            'password' => $this->value($user, 'password'), 'remember_token' => null,
            'user_role' => 'user', 'disabled_at' => $disabled === [] ? null : $now,
            'deleted_at' => $this->value($user, 'deleted_at'), 'credential_version' => 0,
            'created_at' => $now, 'updated_at' => $now,
        ]);
        $targetColumns = array_flip($this->provider->getSchemaBuilder()->getColumnListing($this->targetPasskeys));
        foreach ($passkeys as $key) {
            unset($key['id']);
            $key['user_id'] = $id; // WebAuthn userHandle must stay the same numeric subject.
            $this->provider->table($this->targetPasskeys)->insert(array_intersect_key($key, $targetColumns));
        }
        if ($disabled === []) {
            $this->provider->table('oauth_client_grants')->insert([
                'subject' => $id, 'oauth_client_id' => $this->clientId, 'direct' => true, 'created_at' => $now, 'updated_at' => $now,
            ]);
        }
        $this->host->table($this->settings->ledgerTable)->insert([
            'user_id' => $id, 'provider' => $this->providerName, 'subject' => (string) $id,
            'client_id' => $this->clientId, 'target_fingerprint' => $this->targetFingerprint,
            'source_fingerprint' => $fingerprint, 'passkeys_copied' => count($passkeys),
            'created_at' => $now, 'updated_at' => $now,
        ]);
        $this->host->table($this->settings->table)->where((string) $this->settings->column('id'), $id)->update([
            (string) $this->settings->column('provider') => $this->providerName,
            (string) $this->settings->column('subject') => (string) $id,
        ]);
        $this->provider->table($this->targetAudit)->insert([
            'user_id' => $id, 'event' => 'local_identity_imported', 'auth_method' => 'console',
            'succeeded' => true, 'created_at' => $now, 'updated_at' => $now,
        ]);
    }

    /**
     * @param  list<string>  $disabled
     * @return array{user_id: int, status: string, reason: string, passkeys: int, disabled_reasons: list<string>}
     */
    private function result(int $id, string $status, string $reason, int $passkeys = 0, array $disabled = []): array
    {
        return ['user_id' => $id, 'status' => $status, 'reason' => $reason, 'passkeys' => $passkeys, 'disabled_reasons' => $disabled];
    }
}
