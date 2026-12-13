<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Support\StaticApplicationClients;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

class ApplicationRegistryService
{
    public function __construct(private readonly StaticApplicationClients $staticClients) {}

    /**
     * @param  int|string|null  $actorId  The provider account making the change; null from the host's console.
     */
    public function save(int|string|null $actorId, array $attributes, ?RegisteredApplication $application = null, string $authMethod = 'admin'): RegisteredApplication
    {
        try {
            return DB::connection((new RegisteredApplication)->getConnectionName())->transaction(function () use ($actorId, $attributes, $application, $authMethod): RegisteredApplication {
                $clientIds = $attributes['client_ids'];
                $clients = PassportClient::query()->whereKey($clientIds)->orderBy('id')->lockForUpdate()->get();
                if ($clients->count() !== count($clientIds)
                    || $clients->contains(fn (PassportClient $client): bool => ! $this->staticClients->eligible($client))) {
                    throw ValidationException::withMessages(['client_ids' => 'Select only active static authorization-code clients registered in this provider.']);
                }

                $record = $application === null
                    ? new RegisteredApplication
                    : RegisteredApplication::query()->lockForUpdate()->findOrFail($application->id);
                if ($application === null) {
                    $record->key = $attributes['key'];
                }
                $record->fill(collect($attributes)->only(['name', 'launch_url', 'icon_url', 'enabled'])->all());
                // A typed address is the administrator's choice; leaving it as it was keeps its source.
                if ($record->isDirty('icon_url')) {
                    $record->icon_source = $record->icon_url === null || $record->icon_url === '' ? null : ApplicationIcons::SOURCE_URL;
                }
                $record->save();
                $record->clients()->sync($clientIds);

                AuthAuditLog::create([
                    'user_id' => $actorId,
                    'acting_user_id' => $actorId,
                    'event' => $application === null ? 'application_registered' : 'application_registration_updated',
                    'auth_method' => $authMethod,
                    'succeeded' => true,
                    'metadata' => ['application_key' => $record->key, 'enabled' => $record->enabled, 'icon_url' => $record->icon_url, 'oauth_client_ids' => $clientIds],
                ]);

                return $record->load('clients');
            });
        } catch (UniqueConstraintViolationException) {
            throw ValidationException::withMessages(['application' => 'The application key or OAuth client mapping is already registered.']);
        }
    }
}
