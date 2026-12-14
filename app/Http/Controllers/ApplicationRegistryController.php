<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Requests\SaveRegisteredApplicationRequest;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Services\ApplicationIcons;
use BWH\AuthManager\Services\ApplicationRegistryService;
use BWH\AuthManager\Support\StaticApplicationClients;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\DB;

class ApplicationRegistryController extends Controller
{
    public function page(StaticApplicationClients $staticClients, ApplicationIcons $icons): Response
    {
        return response()->view('admin.applications', [
            'applications' => RegisteredApplication::with('clients')->orderBy('key')->get(),
            'clients' => PassportClient::query()->orderBy('name')->get()->filter(fn (PassportClient $client): bool => $staticClients->eligible($client)),
            'launchEnabled' => (bool) config('application-registry.launch_enabled'),
            'registry' => $this->registry($staticClients, $icons),
        ])->header('Cache-Control', 'private, no-store');
    }

    /** The registry for the Applications page: every registration, its clients, icon and access list. */
    public function index(StaticApplicationClients $staticClients, ApplicationIcons $icons): JsonResponse
    {
        return response()->json($this->registry($staticClients, $icons))->header('Cache-Control', 'private, no-store');
    }

    /** @return array<string, mixed> */
    private function registry(StaticApplicationClients $staticClients, ApplicationIcons $icons): array
    {
        $applications = RegisteredApplication::with('clients')->orderBy('name')->orderBy('key')->get();
        $clientIds = $applications->flatMap(fn (RegisteredApplication $application): array => $application->clients->modelKeys())->unique()->values()->all();
        $holders = DB::table('oauth_client_grants')
            ->whereIn('oauth_client_id', $clientIds)->get(['subject', 'oauth_client_id'])
            ->groupBy('oauth_client_id')->map(fn ($rows) => $rows->pluck('subject')->all());
        $signUp = (array) config('auth-manager.application_registration.applications', []);

        return [
            'applications' => $applications->map(fn (RegisteredApplication $application): array => [
                'id' => $application->id,
                'key' => $application->key,
                'name' => $application->name,
                'launch_url' => $application->launch_url,
                'icon_url' => $application->icon_url,
                'icon_source' => $icons->source($application),
                'enabled' => $application->enabled,
                'client_ids' => $application->clients->modelKeys(),
                'access_list_active' => $application->hasActiveAccessList(),
                'sign_up_enabled' => in_array($application->key, $signUp, true),
                'icon_publisher' => in_array($application->key, (array) config('application-registry.icon_publishers', []), true),
                'people' => collect($application->clients->modelKeys())->flatMap(fn (string $id): array => $holders[$id] ?? [])->unique()->count(),
            ])->values()->all(),
            'clients' => PassportClient::query()->orderBy('name')->get()
                ->filter(fn (PassportClient $client): bool => $staticClients->eligible($client))
                ->map(fn (PassportClient $client): array => ['id' => $client->id, 'name' => $client->name])->values()->all(),
            'launch_enabled' => (bool) config('application-registry.launch_enabled'),
            'icon_lookup' => (bool) config('application-registry.icon_lookup', true),
        ];
    }

    public function store(SaveRegisteredApplicationRequest $request, ApplicationRegistryService $registry): JsonResponse|RedirectResponse
    {
        return $this->saved($request, $registry->save($request->user()->getAuthIdentifier(), $request->validated()), 201);
    }

    public function update(SaveRegisteredApplicationRequest $request, RegisteredApplication $application, ApplicationRegistryService $registry): JsonResponse|RedirectResponse
    {
        return $this->saved($request, $registry->save($request->user()->getAuthIdentifier(), $request->validated(), $application), 200);
    }

    private function saved(SaveRegisteredApplicationRequest $request, RegisteredApplication $application, int $status): JsonResponse|RedirectResponse
    {
        if (! $request->expectsJson()) {
            return redirect()->route('auth-manager.admin.applications')->with('status', 'Application registration saved. OAuth grants and application permissions were not changed.');
        }

        return response()->json(['application' => [
            'id' => $application->id,
            'key' => $application->key,
            'name' => $application->name,
            'launch_url' => $application->launch_url,
            'icon_url' => $application->icon_url,
            'icon_source' => app(ApplicationIcons::class)->source($application),
            'enabled' => $application->enabled,
            'client_ids' => $application->clients->modelKeys(),
        ]], $status)->header('Cache-Control', 'private, no-store');
    }
}
