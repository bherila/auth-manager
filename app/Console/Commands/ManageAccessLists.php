<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\AccessLists\AccessListAdministration;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\AccessLists\DelegatedRolesUpgrade;
use BWH\AuthManager\Services\AccessLists\LegacyAccessUpgrade;
use Illuminate\Console\Command;
use Illuminate\Validation\ValidationException;

/**
 * Check application access lists (docs/application-access-lists.md).
 *
 *   auth-manager:access-lists                       the entries of every registered application
 *   auth-manager:access-lists diff <key>            grants the list and the cache disagree on
 *   auth-manager:access-lists diff <key> --apply    bring the grants in line with the list
 *   auth-manager:access-lists upgrade               move grants and group links an older
 *                                                   directory left onto lists (the 2026-12
 *                                                   migration did this once already)
 *
 * Previews write nothing. Every applied change is audited.
 */
class ManageAccessLists extends Command
{
    protected $signature = 'auth-manager:access-lists
        {action=status : status, diff, put, remove or upgrade}
        {application? : The registered application\'s key for diff, put or remove}
        {--person= : Person ID or exact email}
        {--group= : Group name or ID}
        {--builtin= : everyone, all_users or administrators}
        {--verb= : Entry verb (defaults to access)}
        {--effect= : allow or deny, required for put}
        {--apply : Write the changes the preview lists}
        {--json : Print the result as JSON}';

    protected $description = 'Edit application access lists and check the grants they decide';

    public function handle(ApplicationAccessLists $lists, LegacyAccessUpgrade $upgrade): int
    {
        $action = (string) $this->argument('action');
        if (in_array($action, ['put', 'remove'], true)) {
            return $this->edit($action);
        }
        if ($this->input->hasParameterOption(['--person', '--group', '--builtin', '--effect', '--verb'])) {
            return $this->invalidEntry('Entry options require put or remove.');
        }
        if ($action === 'status') {
            return $this->status($lists);
        }
        if ($action === 'upgrade') {
            return $this->upgrade($upgrade);
        }
        if ($action !== 'diff') {
            $this->components->error('Unknown action. Use status, diff, put, remove or upgrade.');

            return self::INVALID;
        }
        $application = RegisteredApplication::query()->where('key', (string) $this->argument('application'))->first();
        if (! $application instanceof RegisteredApplication) {
            $this->components->error('No registered application has that key.');

            return self::FAILURE;
        }
        $apply = (bool) $this->option('apply');
        $result = $lists->reconcileApplication($application, $apply);
        if ($this->option('json')) {
            $this->line((string) json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return self::SUCCESS;
        }

        return $this->reportDiff($application, $result, $apply);
    }

    private function edit(string $action): int
    {
        $selectors = array_values(array_filter(['person', 'group', 'builtin'],
            fn (string $name): bool => $this->input->hasParameterOption('--'.$name)));
        if (count($selectors) !== 1 || trim((string) $this->option($selectors[0])) === '') {
            return $this->invalidEntry('Specify exactly one of --person, --group or --builtin.');
        }
        $effect = $this->option('effect');
        if ($action === 'put' && ! in_array($effect, ApplicationAccessEntry::EFFECTS, true)) {
            return $this->invalidEntry('For put, specify --effect=allow or --effect=deny.');
        }
        if ($action === 'remove' && $this->input->hasParameterOption('--effect')) {
            return $this->invalidEntry('Remove takes no --effect.');
        }
        $verb = $this->input->hasParameterOption('--verb') ? (string) $this->option('verb') : ApplicationAccessEntry::VERB_ACCESS;
        try {
            $result = app(AccessListAdministration::class)->consoleEntry(
                (string) $this->argument('application'), $selectors[0], trim((string) $this->option($selectors[0])),
                $verb, $effect, (bool) $this->option('apply'),
            );
        } catch (ValidationException $exception) {
            return $this->invalidEntry($exception->getMessage());
        }

        if ($this->option('json')) {
            $this->line(json_encode($result, JSON_THROW_ON_ERROR));
        } else {
            $this->line(sprintf('%s %s %s %s (%s -> %s)', $result['status'], $result['application'],
                $result['verb'], $result['principal'], $result['previous'] ?? 'unset', $result['effect'] ?? 'unset'));
        }

        return self::SUCCESS;
    }

    private function invalidEntry(string $message): int
    {
        if ($this->option('json')) {
            $this->line(json_encode(['error' => $message], JSON_THROW_ON_ERROR));
        } else {
            $this->components->error($message);
        }

        return self::INVALID;
    }

    private function upgrade(LegacyAccessUpgrade $upgrade): int
    {
        $roles = app(DelegatedRolesUpgrade::class);
        if (! $upgrade->pending() && ! $roles->pending()) {
            $this->components->info('Every registered application has its access list, and no group links or delegated-administration roles are left.');

            return self::SUCCESS;
        }
        $result = $upgrade->pending() ? $upgrade->run() : ['applications' => [], 'links_retired' => 0, 'grants_kept' => 0];
        $result['delegated_roles'] = $roles->pending() ? $roles->run() : ['people' => 0, 'entries' => 0, 'dropped' => []];
        if ($this->option('json')) {
            $this->line((string) json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return self::SUCCESS;
        }
        foreach ($result['applications'] as $application) {
            $this->components->twoColumnDetail($application['key'], sprintf('%d %s%s, %d granted, %d revoked',
                $application['entries'], $application['entries'] === 1 ? 'entry' : 'entries',
                $application['everyone'] ? ' (Everyone allowed: sign-up stays open)' : '', $application['granted'], $application['revoked']));
        }
        $this->components->twoColumnDetail('Group links to unregistered clients retired', (string) $result['links_retired']);
        $this->components->twoColumnDetail('Grants they gave, kept as direct grants', (string) $result['grants_kept']);
        $this->components->twoColumnDetail('People whose delegated-administration roles moved onto lists', (string) $result['delegated_roles']['people']);
        $this->components->twoColumnDetail('Entries created for them', (string) $result['delegated_roles']['entries']);
        if ($result['delegated_roles']['dropped'] !== []) {
            $this->components->twoColumnDetail('Roles naming unregistered applications, dropped', implode(', ', $result['delegated_roles']['dropped']));
        }

        return self::SUCCESS;
    }

    private function status(ApplicationAccessLists $lists): int
    {
        $rows = RegisteredApplication::query()->orderBy('key')->get()->map(function (RegisteredApplication $application) use ($lists): array {
            $entries = $lists->entries($application);

            return [
                $application->key,
                $entries->contains('principal', ApplicationAccessEntry::PRINCIPAL_EVERYONE) ? 'allowed' : '-',
                $entries->contains('principal', ApplicationAccessEntry::PRINCIPAL_ALL_USERS) ? 'allowed' : '-',
                $entries->firstWhere('principal', ApplicationAccessEntry::PRINCIPAL_ADMINISTRATORS)->effect ?? '-',
                (string) $entries->where('principal', ApplicationAccessEntry::PRINCIPAL_GROUP)->count(),
                (string) $entries->where('principal', ApplicationAccessEntry::PRINCIPAL_PERSON)->count(),
                (string) $entries->where('effect', ApplicationAccessEntry::EFFECT_DENY)->count(),
            ];
        });
        if ($this->option('json')) {
            $this->line((string) json_encode($rows->values()->all(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return self::SUCCESS;
        }
        $this->table(['Application', 'Everyone', 'Authenticated Users', 'Administrators', 'Groups', 'People', 'Denies'], $rows->all());

        return self::SUCCESS;
    }

    /** @param array{granted: list<array{subject: string, oauth_client_id: string}>, revoked: list<array{subject: string, oauth_client_id: string}>, direct_changed: int} $result */
    private function reportDiff(RegisteredApplication $application, array $result, bool $apply): int
    {
        $this->components->info(sprintf('%s: %s.', $application->key, $result['granted'] === [] && $result['revoked'] === []
            ? 'the grants match the list' : ($apply ? 'brought the grants in line with the list' : 'the grants and the list disagree')));
        $this->reportGrants($result, $apply);

        return $apply || ($result['granted'] === [] && $result['revoked'] === []) ? self::SUCCESS : self::FAILURE;
    }

    /** @param array{granted: list<array{subject: string, oauth_client_id: string}>, revoked: list<array{subject: string, oauth_client_id: string}>, direct_changed: int} $result */
    private function reportGrants(array $result, bool $apply): void
    {
        $this->components->twoColumnDetail($apply ? 'Grants added' : 'Grants that would be added', (string) count($result['granted']));
        $this->components->twoColumnDetail($apply ? 'Grants removed (tokens revoked)' : 'Grants that would be removed', (string) count($result['revoked']));
        $this->components->twoColumnDetail('Direct markers corrected', (string) $result['direct_changed']);
        foreach (['granted' => '+', 'revoked' => '-'] as $kind => $sign) {
            foreach ($result[$kind] as $grant) {
                $this->line(sprintf('  %s subject %s, client %s', $sign, $grant['subject'], $grant['oauth_client_id']));
            }
        }
    }
}
