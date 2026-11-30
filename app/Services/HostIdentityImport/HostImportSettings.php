<?php

namespace BWH\AuthManager\Services\HostIdentityImport;

use BWH\AuthManager\Embedded\EmbeddedContext;
use BWH\AuthManager\Models\User as ProviderUser;
use BWH\AuthManager\Support\Mount;
use Illuminate\Database\Eloquent\Model;
use RuntimeException;

/**
 * Where a host keeps the local accounts auth-manager:import-host-identities moves, read from
 * `auth-manager-embedded.host_import` and checked before any database is touched.
 *
 * Every name is a plain identifier: they are interpolated into the few raw expressions the
 * import needs, and an unexpected one is refused rather than quoted into something else.
 */
final class HostImportSettings
{
    private const KEY = 'auth-manager-embedded.host_import';

    /** Host columns the import cannot work without. */
    public const REQUIRED_COLUMNS = ['id', 'name', 'email', 'password', 'provider', 'subject'];

    /** Host columns a host may not have; each must still be stated, as a name or null. */
    public const OPTIONAL_COLUMNS = ['email_verified_at', 'disabled', 'deleted_at', 'password_change_required'];

    /** Provider passkey columns, each mapped to the host column that holds it. */
    public const PASSKEY_COLUMNS = ['id', 'user_id', 'credential_id', 'credential_id_hash', 'public_key', 'counter', 'rp_id', 'transports'];

    /**
     * @param  array<string, string|null>  $columns
     * @param  array<string, string>|null  $passkeyColumns
     * @param  array<string, mixed>  $requiredHostConfig
     */
    private function __construct(
        public readonly string $connection,
        public readonly string $table,
        public readonly array $columns,
        public readonly string $ledgerTable,
        public readonly ?string $passkeyTable,
        public readonly ?array $passkeyColumns,
        public readonly array $requiredHostConfig,
    ) {}

    public static function resolve(EmbeddedContext $context): self
    {
        $settings = config(self::KEY);
        if (! is_array($settings)) {
            throw self::refused(self::KEY.' is not configured. Publish auth-manager-config or restore the package defaults.');
        }

        $model = self::modelInstance($context, $settings['model'] ?? null);
        $table = $settings['table'] ?? null;
        if ($table === null || $table === '') {
            if ($model === null) {
                throw self::refused('Set '.self::KEY.'.table or '.self::KEY.'.model (or auth.providers.users.model) to the host\'s accounts.');
            }
            $table = $model->getTable();
        }
        $connection = $settings['connection'] ?? null;
        if ($connection === null || $connection === '') {
            $connection = $model?->getConnectionName() ?: $context->hostConnection();
        }
        if (! is_string($connection) || $connection === Mount::EMBEDDED_CONNECTION) {
            throw self::refused(self::KEY.'.connection must name the host\'s connection, not the provider\'s.');
        }

        $configured = $settings['columns'] ?? null;
        if (! is_array($configured)) {
            throw self::refused(self::KEY.'.columns must describe the host\'s account columns.');
        }
        $columns = [];
        foreach (self::REQUIRED_COLUMNS as $name) {
            $columns[$name] = self::identifier($configured[$name] ?? null, self::KEY.".columns.{$name}");
        }
        foreach (self::OPTIONAL_COLUMNS as $name) {
            if (! array_key_exists($name, $configured)) {
                // Silently skipping, say, a disabled flag would import a disabled account as active.
                throw self::refused(self::KEY.".columns.{$name} must be set: the host's column, or null when it has none.");
            }
            $columns[$name] = $configured[$name] === null ? null : self::identifier($configured[$name], self::KEY.".columns.{$name}");
        }
        if (count(array_unique(array_filter($columns))) !== count(array_filter($columns))) {
            throw self::refused(self::KEY.'.columns must name a different host column for each purpose.');
        }

        $passkeys = (array) ($settings['passkeys'] ?? []);
        $passkeyTable = array_key_exists('table', $passkeys) ? $passkeys['table'] : null;
        if ($passkeyTable === null || $passkeyTable === '') {
            $passkeyTable = $context->hostConfig('bherila-auth.passkeys.table');
            if ($passkeyTable === null || $passkeyTable === '') {
                throw self::refused('Set '.self::KEY.'.passkeys.table to the host\'s passkey table, or to false when the host has no local passkeys.');
            }
        }
        $passkeyColumns = null;
        if ($passkeyTable === false) {
            $passkeyTable = null;
        } else {
            $passkeyTable = self::identifier($passkeyTable, self::KEY.'.passkeys.table');
            $passkeyColumns = [];
            foreach (self::PASSKEY_COLUMNS as $name) {
                $passkeyColumns[$name] = self::identifier(($passkeys['columns'] ?? [])[$name] ?? null, self::KEY.".passkeys.columns.{$name}");
            }
            if (count(array_unique($passkeyColumns)) !== count($passkeyColumns)) {
                throw self::refused(self::KEY.'.passkeys.columns must name a different host column for each purpose.');
            }
        }

        $required = $settings['required_host_config'] ?? [];
        if (! is_array($required) || ($required !== [] && array_is_list($required))) {
            throw self::refused(self::KEY.'.required_host_config must map host configuration keys to their required values.');
        }

        return new self(
            $connection,
            self::identifier($table, self::KEY.'.table'),
            $columns,
            self::identifier($settings['ledger_table'] ?? null, self::KEY.'.ledger_table'),
            $passkeyTable,
            $passkeyColumns,
            $required,
        );
    }

    /** The host column for a purpose; null for an optional one the host does not have. */
    public function column(string $purpose): ?string
    {
        return $this->columns[$purpose] ?? null;
    }

    private static function modelInstance(EmbeddedContext $context, mixed $model): ?Model
    {
        if ($model === null || $model === '') {
            // The host's stock user provider, when it names a usable model; otherwise the
            // table and connection settings have to stand on their own.
            $fallback = $context->hostConfig('auth.providers.users.model');

            return is_string($fallback) && is_subclass_of($fallback, Model::class) && ! is_a($fallback, ProviderUser::class, true)
                ? new $fallback : null;
        }
        if (! is_string($model) || ! class_exists($model) || ! is_subclass_of($model, Model::class)) {
            throw self::refused(self::KEY.'.model must name the host\'s Eloquent account model.');
        }
        if (is_a($model, ProviderUser::class, true)) {
            throw self::refused(self::KEY.'.model must be the host\'s account model, not the provider\'s.');
        }

        return new $model;
    }

    private static function identifier(mixed $value, string $key): string
    {
        if (! is_string($value) || preg_match('/\A[a-zA-Z_][a-zA-Z0-9_]*\z/', $value) !== 1) {
            throw self::refused("{$key} must be a plain table or column name.");
        }

        return $value;
    }

    private static function refused(string $message): RuntimeException
    {
        return new RuntimeException('Host identity import is not configured: '.$message);
    }
}
