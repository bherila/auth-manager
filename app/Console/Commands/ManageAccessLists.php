<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\AccessLists\AccessListAdministration;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use Illuminate\Console\Command;
use Illuminate\Validation\ValidationException;

/**
 * Turn application access lists on, one application at a time (docs/application-access-lists.md).
 *
 *   auth-manager:access-lists                       status of every registered application
 *   auth-manager:access-lists import <key>          preview the list built from today's grants
 *   auth-manager:access-lists import <key> --apply  create it and make it decide access
 *     (an application with sign-up enabled also needs --everyone or --close-sign-up)
 *   auth-manager:access-lists diff <key>            grants the list and the cache disagree on
 *   auth-manager:access-lists diff <key> --apply    bring the grants in line with the list
 *   auth-manager:access-lists deactivate <key>      back to grants and group links
 *
 * Previews write nothing. Every applied change is audited.
 */
class ManageAccessLists extends Command
{
    protected $signature = 'auth-manager:access-lists
        {action=status : status, import, diff or deactivate}
        {application? : The registered application\'s key}
        {--apply : Write the changes the preview lists}
        {--everyone : On import, keep the application\'s sign-up open by allowing Everyone (also allows every account)}
        {--close-sign-up : On import, close the application\'s sign-up}
        {--json : Print the result as JSON}';

    protected $description = 'Preview, import, check and deactivate application access lists';

    public function handle(ApplicationAccessLists $lists, AccessListAdministration $administration): int
    {
        $action = (string) $this->argument('action');
        if ($action === 'status') {
            return $this->status($lists);
        }
        if (! in_array($action, ['import', 'diff', 'deactivate'], true)) {
            $this->components->error('Unknown action. Use status, import, diff or deactivate.');

            return self::INVALID;
        }
        $application = RegisteredApplication::query()->where('key', (string) $this->argument('application'))->first();
        if (! $application instanceof RegisteredApplication) {
            $this->components->error('No registered application has that key.');

            return self::FAILURE;
        }
        $apply = (bool) $this->option('apply');

        try {
            $result = match ($action) {
                'import' => $administration->activate($application, $apply, everyone: $this->everyone()),
                'diff' => $this->diff($lists, $application, $apply),
                'deactivate' => $administration->deactivate($application),
            };
        } catch (ValidationException $exception) {
            $this->components->error(collect($exception->errors())->flatten()->first() ?? 'The access list cannot be changed.');

            return self::FAILURE;
        }

        if ($this->option('json')) {
            $this->line((string) json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return self::SUCCESS;
        }

        return match ($action) {
            'import' => $this->reportImport($application, $result, $apply),
            'diff' => $this->reportDiff($application, $result, $apply),
            'deactivate' => $this->reportDeactivate($application, $result),
        };
    }

    private function everyone(): ?bool
    {
        if ($this->option('everyone') && $this->option('close-sign-up')) {
            throw ValidationException::withMessages(['application' => 'Choose --everyone or --close-sign-up, not both.']);
        }

        return $this->option('everyone') ? true : ($this->option('close-sign-up') ? false : null);
    }

    private function status(ApplicationAccessLists $lists): int
    {
        $rows = RegisteredApplication::query()->orderBy('key')->get()->map(function (RegisteredApplication $application) use ($lists): array {
            $entries = $lists->entries($application);

            return [
                $application->key,
                $application->hasActiveAccessList() ? 'active since '.$application->access_list_enabled_at?->toIso8601String() : 'grants and groups',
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
        $this->table(['Application', 'Access decided by', 'Everyone', 'All users', 'Administrators', 'Groups', 'People', 'Denies'], $rows->all());

        return self::SUCCESS;
    }

    /** @return array{granted: list<array{subject: string, oauth_client_id: string}>, revoked: list<array{subject: string, oauth_client_id: string}>, direct_changed: int} */
    private function diff(ApplicationAccessLists $lists, RegisteredApplication $application, bool $apply): array
    {
        if (! $application->hasActiveAccessList()) {
            throw ValidationException::withMessages(['application' => 'The application has no active access list.']);
        }

        return $lists->reconcileApplication($application, $apply);
    }

    /** @param array{entries: list<array<string, mixed>>, group_links: int, granted: list<array{subject: string, oauth_client_id: string}>, revoked: list<array{subject: string, oauth_client_id: string}>, direct_changed: int, admissions: int, sign_up_enabled: bool, applied: bool} $result */
    private function reportImport(RegisteredApplication $application, array $result, bool $apply): int
    {
        $people = collect($result['entries'])->where('principal', ApplicationAccessEntry::PRINCIPAL_PERSON)->count();
        $groups = collect($result['entries'])->where('principal', ApplicationAccessEntry::PRINCIPAL_GROUP)->count();
        $this->components->info(sprintf('%s: %s %d person %s and %d group %s.', $application->key, $apply ? 'created' : 'would create',
            $people, $people === 1 ? 'entry' : 'entries', $groups, $groups === 1 ? 'entry' : 'entries'));
        $this->components->twoColumnDetail('Group links moved onto the list', (string) $result['group_links']);
        $this->components->twoColumnDetail($apply ? 'Admissions recorded for current holders' : 'Admissions to record for current holders', (string) $result['admissions']);
        if ($result['sign_up_enabled']) {
            $open = collect($result['entries'])->contains('principal', ApplicationAccessEntry::PRINCIPAL_EVERYONE);
            $this->components->twoColumnDetail('Sign-up through the application', $open ? 'stays open (Everyone allowed)' : ($apply ? 'closed' : 'choose --everyone or --close-sign-up'));
        }
        $this->reportGrants($result, $apply);
        if (! $apply) {
            $this->line('Nothing was changed. Re-run with --apply to create the list and make it decide access.');
        }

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

    /** @param array{direct: int, group_links: int} $result */
    private function reportDeactivate(RegisteredApplication $application, array $result): int
    {
        $this->components->info(sprintf('%s: access is decided by grants and groups again (%d direct, %d group links).',
            $application->key, $result['direct'], $result['group_links']));

        return self::SUCCESS;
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
