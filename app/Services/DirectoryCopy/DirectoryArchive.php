<?php

namespace BWH\AuthManager\Services\DirectoryCopy;

use BWH\AuthManager\Models\SignInRule;
use InvalidArgumentException;

/** Private, checksummed transport. The checksum detects corruption, not an untrusted sender. */
final class DirectoryArchive
{
    public const FORMAT = 'auth-manager.directory-copy';

    /**
     * 2: access groups and the direct-grant flag. 3: `users.subject` and
     * `identity_tombstones.provider_subject`. 4: default access, `access_groups.auto_join` and
     * `access_group_opt_outs`. 5: application access lists, `application_access_entries`,
     * `application_admissions`, `application_invite_allowances`, `application_invite_codes`,
     * `application_invite_code_redemptions`, `registered_applications.access_list_enabled_at` and
     * `default_invite_allowance`, and `access_invitations.invite_code_id`. 6:
     * `access_invitations.registration`. 7: nested groups, `access_group_nestings`.
     * 8: federation configuration, linked identities and emergency-access designations.
     * 9: `identity_providers.type_settings`, and no `optional` rule mode. 10: who paid for
     * invitations and codes, `application_invite_codes.personal`, and each application's
     * `invitation_days` and `return_expired_invites`. 11: each application's minimum sign-in.
     * 12: `sign_in_rules.automatic_linking`, and links made automatically. 13: the access groups an
     * invitation gives, who chose them and what became of them. 14: merged accounts, `users.merged_into_id`,
     * `identity_merges` and `identity_merge_clients`. 15: `application_invite_codes.generated`.
     */
    public const VERSION = 15;

    /**
     * Versions still read. A version 2 archive's subjects were its account ids; an archive
     * older than 4 had no default groups and no opt-outs; one older than 5 had no access lists;
     * one older than 6 had no sign-up links; one older than 7 had no nested groups.
     * Before version 8, archives carried no federation tables. One older than 9 had no provider
     * type settings, and its `optional` rules are `preferred`. One older than 10 did not record
     * who paid for an invitation, so its invitations are given back as that release did. One older
     * than 11 had no minimum sign-in. One older than 12 had no rule that links automatically. One
     * older than 13 had no invitation that gives groups.
     */
    public const READABLE = [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    public const MAX_BYTES = 67108864;

    /** @param array<string, mixed> $payload */
    public static function encode(array $payload): string
    {
        $bytes = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

        return json_encode([
            'format' => self::FORMAT,
            'version' => self::VERSION,
            'sha256' => hash('sha256', $bytes),
            'payload' => base64_encode($bytes),
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)."\n";
    }

    /** @return array{checksum: string, payload: array<string, mixed>} */
    public static function decode(string $bytes): array
    {
        if (strlen($bytes) > self::MAX_BYTES) {
            throw new InvalidArgumentException('Directory archive exceeds the size limit.');
        }
        try {
            $envelope = json_decode($bytes, true, 64, JSON_THROW_ON_ERROR);
            if (! is_array($envelope) || array_keys($envelope) !== ['format', 'version', 'sha256', 'payload']
                || $envelope['format'] !== self::FORMAT || ! in_array($envelope['version'], self::READABLE, true)
                || ! is_string($envelope['payload']) || ! is_string($envelope['sha256'])) {
                throw new InvalidArgumentException('Unsupported directory archive format.');
            }
            $payloadBytes = base64_decode($envelope['payload'], true);
            if ($payloadBytes === false || ! hash_equals(hash('sha256', $payloadBytes), $envelope['sha256'])) {
                throw new InvalidArgumentException('Directory archive checksum does not match.');
            }
            $payload = json_decode($payloadBytes, true, 64, JSON_THROW_ON_ERROR);
            if (! is_array($payload)) {
                throw new InvalidArgumentException('Directory archive payload is invalid.');
            }
        } catch (\JsonException) {
            throw new InvalidArgumentException('Directory archive is not valid JSON.');
        }

        if ($envelope['version'] === 2) {
            $payload = self::fromVersion2($payload);
        }
        if ($envelope['version'] < 4) {
            $payload = self::fromVersion3($payload);
        }
        if ($envelope['version'] < 5) {
            $payload = self::fromVersion4($payload);
        }
        if ($envelope['version'] < 6) {
            $payload = self::fromVersion5($payload);
        }
        if ($envelope['version'] < 7) {
            $payload = self::fromVersion6($payload);
        }

        if ($envelope['version'] < 8 && is_array($payload['tables'] ?? null) && is_array($payload['sequence_floors'] ?? null)) {
            foreach (array_keys(FederationArchive::COLUMNS) as $name) {
                if (($payload['tables'][$name] ?? []) !== [] || ($payload['sequence_floors'][$name] ?? 1) !== 1) {
                    throw new InvalidArgumentException('An older directory archive cannot carry federation data.');
                }
                $payload['tables'][$name] = [];
                $payload['sequence_floors'][$name] = 1;
            }
        }
        if ($envelope['version'] < 9) {
            $payload = self::fromVersion8($payload);
        }
        if ($envelope['version'] < 10) {
            $payload = self::fromVersion9($payload);
        }
        if ($envelope['version'] < 11) {
            $payload = self::fromVersion10($payload);
        }
        if ($envelope['version'] < 12) {
            $payload = self::fromVersion11($payload);
        }
        if ($envelope['version'] < 13) {
            $payload = self::fromVersion12($payload);
        }
        if ($envelope['version'] < 14 && is_array($payload['tables'] ?? null) && is_array($payload['sequence_floors'] ?? null)) {
            foreach (['identity_merges', 'identity_merge_clients'] as $name) {
                $payload['tables'][$name] ??= [];
                $payload['sequence_floors'][$name] ??= 1;
            }
        }

        if ($envelope['version'] < 15) {
            $payload = self::fromVersion14($payload);
        }

        return ['checksum' => $envelope['sha256'], 'payload' => $payload];
    }

    /**
     * Version 2 predates subjects as a column: every account's subject was its id, and every
     * tombstone's its numeric subject. Add both in their version 3 positions, still packed, and
     * leave anything malformed for the import's validation to refuse.
     *
     * @param  array<mixed>  $payload
     * @return array<mixed>
     */
    private static function fromVersion2(array $payload): array
    {
        $upgrade = static function (mixed $rows, string $after, string $column, string $from): mixed {
            if (! is_array($rows)) {
                return $rows;
            }

            return array_map(static function (mixed $row) use ($after, $column, $from): mixed {
                if (! is_array($row) || ! array_key_exists($after, $row) || ! array_key_exists($from, $row) || array_key_exists($column, $row)) {
                    return $row;
                }
                $upgraded = [];
                foreach ($row as $key => $value) {
                    $upgraded[$key] = $value;
                    if ($key === $after) {
                        $upgraded[$column] = $row[$from];
                    }
                }

                return $upgraded;
            }, $rows);
        };
        if (isset($payload['tables']) && is_array($payload['tables'])) {
            if (array_key_exists('users', $payload['tables'])) {
                $payload['tables']['users'] = $upgrade($payload['tables']['users'], 'id', 'subject', 'id');
            }
            if (array_key_exists('identity_tombstones', $payload['tables'])) {
                $payload['tables']['identity_tombstones'] = $upgrade($payload['tables']['identity_tombstones'], 'subject', 'provider_subject', 'subject');
            }
        }

        return $payload;
    }

    /**
     * Version 3 predates default access: no group joined new accounts and nobody had opted out.
     * Add `auto_join` as false after each group's description, and an empty opt-out table with
     * its identifier floor, each in its version 4 position. Anything malformed is left for the
     * import's validation to refuse.
     *
     * @param  array<mixed>  $payload
     * @return array<mixed>
     */
    private static function fromVersion3(array $payload): array
    {
        if (! isset($payload['tables']) || ! is_array($payload['tables'])) {
            return $payload;
        }
        if (isset($payload['tables']['access_groups']) && is_array($payload['tables']['access_groups'])) {
            $payload['tables']['access_groups'] = array_map(static function (mixed $row): mixed {
                if (! is_array($row) || ! array_key_exists('description', $row) || array_key_exists('auto_join', $row)) {
                    return $row;
                }
                $upgraded = [];
                foreach ($row as $key => $value) {
                    $upgraded[$key] = $value;
                    if ($key === 'description') {
                        $upgraded['auto_join'] = base64_encode('0');
                    }
                }

                return $upgraded;
            }, $payload['tables']['access_groups']);
        }
        $payload['tables'] = self::insertAfter($payload['tables'], 'access_group_clients', 'access_group_opt_outs', []);
        if (isset($payload['sequence_floors']) && is_array($payload['sequence_floors'])) {
            $payload['sequence_floors'] = self::insertAfter($payload['sequence_floors'], 'access_group_clients', 'access_group_opt_outs', 1);
        }

        return $payload;
    }

    /**
     * Version 4 predates access lists: no application had one. Add a null
     * `access_list_enabled_at` and `default_invite_allowance` after each application's
     * `enabled`, a null `invite_code_id` after each invitation's `requesting_client_id`, and
     * empty entries, admissions, allowances and codes tables with their identifier floors, each
     * in its version 5 position. Anything malformed is left for
     * the import's validation to refuse.
     *
     * @param  array<mixed>  $payload
     * @return array<mixed>
     */
    private static function fromVersion4(array $payload): array
    {
        if (! isset($payload['tables']) || ! is_array($payload['tables'])) {
            return $payload;
        }
        if (isset($payload['tables']['registered_applications']) && is_array($payload['tables']['registered_applications'])) {
            $payload['tables']['registered_applications'] = array_map(static function (mixed $row): mixed {
                if (! is_array($row) || ! array_key_exists('enabled', $row) || array_key_exists('access_list_enabled_at', $row)) {
                    return $row;
                }

                return self::insertAfter(self::insertAfter($row, 'enabled', 'access_list_enabled_at', null), 'access_list_enabled_at', 'default_invite_allowance', null);
            }, $payload['tables']['registered_applications']);
        }
        $payload['tables'] = self::insertAfter($payload['tables'], 'registered_application_clients', 'application_access_entries', []);
        $payload['tables'] = self::insertAfter($payload['tables'], 'application_access_entries', 'application_admissions', []);
        $payload['tables'] = self::insertAfter($payload['tables'], 'application_admissions', 'application_invite_allowances', []);
        $payload['tables'] = self::insertAfter($payload['tables'], 'application_invite_allowances', 'application_invite_codes', []);
        $payload['tables'] = self::insertAfter($payload['tables'], 'application_invite_codes', 'application_invite_code_redemptions', []);
        if (isset($payload['tables']['access_invitations']) && is_array($payload['tables']['access_invitations'])) {
            $payload['tables']['access_invitations'] = array_map(static fn (mixed $row): mixed => ! is_array($row) || ! array_key_exists('requesting_client_id', $row) || array_key_exists('invite_code_id', $row)
                ? $row
                : self::insertAfter($row, 'requesting_client_id', 'invite_code_id', null), $payload['tables']['access_invitations']);
        }
        if (isset($payload['sequence_floors']) && is_array($payload['sequence_floors'])) {
            $payload['sequence_floors'] = self::insertAfter($payload['sequence_floors'], 'registered_application_clients', 'application_access_entries', 1);
            $payload['sequence_floors'] = self::insertAfter($payload['sequence_floors'], 'application_access_entries', 'application_admissions', 1);
            $payload['sequence_floors'] = self::insertAfter($payload['sequence_floors'], 'application_admissions', 'application_invite_allowances', 1);
            $payload['sequence_floors'] = self::insertAfter($payload['sequence_floors'], 'application_invite_allowances', 'application_invite_codes', 1);
            $payload['sequence_floors'] = self::insertAfter($payload['sequence_floors'], 'application_invite_codes', 'application_invite_code_redemptions', 1);
        }

        return $payload;
    }

    /**
     * Version 5 predates sign-up links: no invitation was one. Add a packed '0' `registration` after
     * each invitation's `invite_code_id`. Anything malformed is left for the import's validation
     * to refuse.
     *
     * @param  array<mixed>  $payload
     * @return array<mixed>
     */
    private static function fromVersion5(array $payload): array
    {
        if (isset($payload['tables']['access_invitations']) && is_array($payload['tables']['access_invitations'])) {
            $payload['tables']['access_invitations'] = array_map(static fn (mixed $row): mixed => is_array($row)
                ? self::insertAfter($row, 'invite_code_id', 'registration', base64_encode('0'))
                : $row, $payload['tables']['access_invitations']);
        }

        return $payload;
    }

    /**
     * Version 6 predates nested groups: no group was inside another. Add an empty
     * `access_group_nestings` table and its identifier floor after the opt-outs.
     *
     * @param  array<mixed>  $payload
     * @return array<mixed>
     */
    private static function fromVersion6(array $payload): array
    {
        if (isset($payload['tables']) && is_array($payload['tables'])) {
            $payload['tables'] = self::insertAfter($payload['tables'], 'access_group_opt_outs', 'access_group_nestings', []);
        }
        if (isset($payload['sequence_floors']) && is_array($payload['sequence_floors'])) {
            $payload['sequence_floors'] = self::insertAfter($payload['sequence_floors'], 'access_group_opt_outs', 'access_group_nestings', 1);
        }

        return $payload;
    }

    /**
     * Version 8 predates provider type settings, and still had the `optional` rule mode, which
     * behaved as `preferred`. Anything malformed is left for the import's validation to refuse.
     *
     * @param  array<mixed>  $payload
     * @return array<mixed>
     */
    private static function fromVersion8(array $payload): array
    {
        if (isset($payload['tables']['identity_providers']) && is_array($payload['tables']['identity_providers'])) {
            $payload['tables']['identity_providers'] = array_map(static fn (mixed $row): mixed => is_array($row)
                ? self::insertAfter($row, 'callback_issuer_policy', 'type_settings', null)
                : $row, $payload['tables']['identity_providers']);
        }
        if (isset($payload['tables']['sign_in_rules']) && is_array($payload['tables']['sign_in_rules'])) {
            $payload['tables']['sign_in_rules'] = array_map(static function (mixed $row): mixed {
                if (is_array($row) && is_string($row['mode'] ?? null)) {
                    $row['mode'] = base64_encode(SignInRule::currentMode((string) base64_decode($row['mode'], true)));
                }

                return $row;
            }, $payload['tables']['sign_in_rules']);
        }

        return $payload;
    }

    /**
     * Version 9 predates recorded payers and per-application invitation settings: nothing was
     * recorded, no code was personal, and every application had the defaults. Anything malformed is
     * left for the import's validation to refuse.
     *
     * @param  array<mixed>  $payload
     * @return array<mixed>
     */
    private static function fromVersion9(array $payload): array
    {
        $false = base64_encode('0');
        $added = [
            'registered_applications' => ['default_invite_allowance', ['invitation_days' => null, 'return_expired_invites' => $false]],
            'access_invitations' => ['registration', ['allowance_subject' => null, 'allowance_expires_at' => null, 'allowance_settled_at' => null]],
            'application_invite_codes' => ['payload', ['personal' => $false, 'allowance_subject' => null, 'allowance_expires_at' => null, 'allowance_settled_at' => null]],
        ];
        foreach ($added as $table => [$after, $columns]) {
            if (! isset($payload['tables'][$table]) || ! is_array($payload['tables'][$table])) {
                continue;
            }
            $payload['tables'][$table] = array_map(static function (mixed $row) use ($after, $columns): mixed {
                foreach (is_array($row) ? $columns : [] as $column => $value) {
                    $row = self::insertAfter($row, $after, $column, $value);
                    $after = $column;
                }

                return $row;
            }, $payload['tables'][$table]);
        }

        return $payload;
    }

    /**
     * Version 10 predates the minimum sign-in: every application accepted any. Anything malformed
     * is left for the import's validation to refuse.
     *
     * @param  array<mixed>  $payload
     * @return array<mixed>
     */
    private static function fromVersion10(array $payload): array
    {
        if (isset($payload['tables']['registered_applications']) && is_array($payload['tables']['registered_applications'])) {
            $payload['tables']['registered_applications'] = array_map(static fn (mixed $row): mixed => is_array($row)
                ? self::insertAfter(self::insertAfter($row, 'return_expired_invites', 'minimum_sign_in', null), 'minimum_sign_in', 'minimum_sign_in_on_refresh', null)
                : $row, $payload['tables']['registered_applications']);
        }

        return $payload;
    }

    /**
     * Version 11 predates automatic linking: no rule opted in. Anything malformed is left for the
     * import's validation to refuse.
     *
     * @param  array<mixed>  $payload
     * @return array<mixed>
     */
    private static function fromVersion11(array $payload): array
    {
        if (isset($payload['tables']['sign_in_rules']) && is_array($payload['tables']['sign_in_rules'])) {
            $payload['tables']['sign_in_rules'] = array_map(static fn (mixed $row): mixed => is_array($row)
                ? self::insertAfter($row, 'refresh_window_days', 'automatic_linking', base64_encode('0'))
                : $row, $payload['tables']['sign_in_rules']);
        }

        return $payload;
    }

    /**
     * Version 12 predates groups on invitations: none gave any. Anything malformed is left for the
     * import's validation to refuse.
     *
     * @param  array<mixed>  $payload
     * @return array<mixed>
     */
    private static function fromVersion12(array $payload): array
    {
        if (isset($payload['tables']['access_invitations']) && is_array($payload['tables']['access_invitations'])) {
            $payload['tables']['access_invitations'] = array_map(static function (mixed $row): mixed {
                $after = 'access';
                foreach (is_array($row) ? ['access_group_ids', 'groups_chosen_by', 'groups_chooser_credential_version', 'groups_outcome'] : [] as $column) {
                    $row = self::insertAfter($row, $after, $column, null);
                    $after = $column;
                }

                return $row;
            }, $payload['tables']['access_invitations']);
        }

        return $payload;
    }

    /**
     * @param  array<mixed>  $items
     * @return array<mixed>
     */
    private static function insertAfter(array $items, string $after, string $key, mixed $value): array
    {
        if (array_key_exists($key, $items) || ! array_key_exists($after, $items)) {
            return $items;
        }
        $result = [];
        foreach ($items as $name => $item) {
            $result[$name] = $item;
            if ($name === $after) {
                $result[$key] = $value;
            }
        }

        return $result;
    }

    /** @param array<string, mixed> $row @return array<string, string|null> */
    public static function packRow(array $row): array
    {
        // Binary credential data must survive JSON exactly, including non-UTF-8 bytes.
        return array_map(static fn (mixed $value): ?string => $value === null ? null : base64_encode((string) $value), $row);
    }

    /** @param array<string, mixed> $row @return array<string, string|null> */
    public static function unpackRow(array $row): array
    {
        return array_map(static function (mixed $value): ?string {
            if ($value === null) {
                return null;
            }
            if (! is_string($value) || ($decoded = base64_decode($value, true)) === false) {
                throw new InvalidArgumentException('Directory archive contains an invalid encoded value.');
            }

            return $decoded;
        }, $row);
    }

    /**
     * Version 14 did not record which invite codes were generated. Personal links always were; any
     * other keeps the tighter limits of a chosen one. Anything malformed is left for the import's
     * validation to refuse.
     *
     * @param  array<mixed>  $payload
     * @return array<mixed>
     */
    private static function fromVersion14(array $payload): array
    {
        if (isset($payload['tables']['application_invite_codes']) && is_array($payload['tables']['application_invite_codes'])) {
            $payload['tables']['application_invite_codes'] = array_map(static fn (mixed $row): mixed => is_array($row)
                ? self::insertAfter($row, 'personal', 'generated', $row['personal'] ?? null)
                : $row, $payload['tables']['application_invite_codes']);
        }

        return $payload;
    }
}
