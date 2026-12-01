<?php

namespace BWH\AuthManager\Support;

use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** Trusted registry destinations, retaining legacy client labels during registry rollout. */
class RelyingApplications
{
    /**
     * Applications the given account may use, in display order. Grants are keyed by the
     * account's row id (`oauth_client_grants.subject`), not by the subject sent to applications.
     *
     * @return list<array{key: string, name: string, url: string}>
     */
    public function forSubject(string $subject): array
    {
        return $this->applications($subject, (bool) config('application-registry.launch_enabled', false));
    }

    /** @return list<array{key: string, name: string, url: string}> */
    public function registeredForSubject(string $subject): array
    {
        return $this->applications($subject, true);
    }

    /**
     * The provider home's launcher: the registry entries the account may open, with each
     * entry's optional icon. Like the default-application launch, it reads the registry
     * whether or not `launch_enabled` has moved the `apps` claim onto it: the registry is the
     * administrator's list of launchable applications. Legacy identity labels still use
     * their clients' names; this page uses the registered names and icons. The icon stays off {@see self::forSubject()}, the
     * identity response's `apps` claim, which keeps its documented shape.
     *
     * @return list<array{key: string, name: string, url: string, icon: string|null}>
     */
    public function launcherForSubject(string $subject): array
    {
        return $this->applications($subject, true, withIcons: true);
    }

    /** @return list<array{key: string, name: string, url: string, icon?: string|null}> Icons only from the registry. */
    private function applications(string $subject, bool $useRegistry, bool $withIcons = false): array
    {
        $staticClients = new StaticApplicationClients;
        $grantedClientIds = DB::table('oauth_client_grants')->where('subject', $subject)->pluck('oauth_client_id');
        $clients = PassportClient::query()
            ->whereIn('oauth_clients.id', $grantedClientIds)
            ->where('oauth_clients.revoked', false)
            ->orderBy('oauth_clients.name')
            ->select('oauth_clients.*')
            ->get()
            ->filter(fn (PassportClient $client): bool => $staticClients->eligible($client));

        $applications = RegisteredApplication::query()
            ->where('enabled', true)
            ->whereHas('clients', fn ($query) => $query->whereIn('oauth_clients.id', $clients->modelKeys()))
            ->with(['clients' => fn ($query) => $query->whereIn('oauth_clients.id', $clients->modelKeys())])
            ->orderBy('name')->orderBy('key')->get();

        if ($useRegistry) {
            return $applications
                ->map(fn (RegisteredApplication $application): array => [
                    'key' => $application->key,
                    'name' => $application->name,
                    'url' => $application->launch_url,
                    ...($withIcons ? ['icon' => $application->icon_url] : []),
                ])->all();
        }

        $apps = [];

        foreach ($clients as $client) {
            $application = $applications->first(
                fn (RegisteredApplication $application): bool => $application->clients->contains($client),
            );

            if ($application === null) {
                continue;
            }

            $apps[] = [
                'key' => Str::slug((string) $client->name),
                'name' => (string) $client->name,
                'url' => $application->launch_url,
            ];
        }

        return $apps;
    }
}
