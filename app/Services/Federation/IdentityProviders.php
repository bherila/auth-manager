<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\LinkedIdentity;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\ProviderTypes\ProviderTypes;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Support\Locales;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Mail;
use Illuminate\Validation\ValidationException;
use SensitiveParameter;

/**
 * Administering upstream identity providers (docs/federation.md, "Identity providers"). Every change
 * needs recent authentication and stays inside the deployment limits ({@see FederationLimits}):
 * the issuer must be permitted and never this provider's own, and the client secret is a reference
 * deployment configuration declares, or one another instance handed over ({@see Connect\InstanceConnections}). Every change is audited with the names of the changed fields.
 */
final class IdentityProviders
{
    /** Fields an administrator may change after creation. The key and type are fixed. */
    public const MUTABLE = ['display_name', 'issuer', 'client_id', 'client_secret_reference', 'enabled', 'callback_issuer_policy', 'type_settings'];

    public function __construct(
        private readonly ProviderAdministrators $administrators,
        private readonly FederationLimits $limits,
        private readonly FederationAudit $audit,
        private readonly ProviderTypes $types,
    ) {}

    /**
     * @param  array{key: string, display_name: string, type: string, issuer: string|null, client_id: string, client_secret_reference: string|null, enabled: bool, callback_issuer_policy: string|null, type_settings?: array<string, mixed>|null}  $attributes
     * @param  string|null  $clientSecret  one the upstream handed over, to store encrypted
     */
    public function create(Request $request, User $actor, array $attributes, #[SensitiveParameter] ?string $clientSecret = null): IdentityProvider
    {
        return DB::transaction(function () use ($request, $actor, $attributes, $clientSecret): IdentityProvider {
            $this->administrators->actor($this->administrators->lockDirectory(), $actor, $request, recent: true);
            $settings = $this->typeSettings($attributes['type'], $attributes['type_settings'] ?? null);
            unset($attributes['type_settings']);
            if ($settings !== null) {
                $attributes['type_settings'] = $settings;
            }
            $attributes = [...$attributes, ...$this->fixedByType($attributes['type'], $settings, $attributes)];
            $this->assertWithinLimits($attributes['issuer'], $attributes['client_secret_reference']);
            if (IdentityProvider::query()->where('key', $attributes['key'])->exists()) {
                throw ValidationException::withMessages(['key' => __('Another identity provider already uses this key.')]);
            }
            $this->assertIssuerUnclaimed($attributes['issuer'], null);
            $provider = new IdentityProvider;
            $provider->forceFill($attributes);
            $provider->client_secret = $clientSecret;
            $this->save($provider);
            $this->audit->provider($request, $actor, FederationAudit::EVENT_PROVIDER_CREATED, $provider,
                [...array_keys($attributes), ...($clientSecret === null ? [] : ['client_secret'])]);

            return $provider;
        }, 3);
    }

    /**
     * @param  array<string, mixed>  $changes  a subset of {@see self::MUTABLE}
     * @param  string|null  $clientSecret  one the upstream handed over, to store encrypted
     */
    public function update(Request $request, User $actor, IdentityProvider $provider, array $changes, #[SensitiveParameter] ?string $clientSecret = null): IdentityProvider
    {
        return DB::transaction(function () use ($request, $actor, $provider, $changes, $clientSecret): IdentityProvider {
            $directory = $this->administrators->lockDirectory();
            $this->administrators->actor($directory, $actor, $request, recent: true);
            $locked = IdentityProvider::query()->whereKey($provider->getKey())->lockForUpdate()->firstOrFail();
            // The secret is from the issuer the caller read, which may have been edited since.
            if ($clientSecret !== null && $locked->issuer !== $provider->issuer) {
                throw ValidationException::withMessages(['issuer' => __('This provider\'s issuer changed while it was reconnecting. Reconnect again.')]);
            }
            if (array_key_exists('type_settings', $changes)) {
                $settings = $this->typeSettings($locked->type, $changes['type_settings']);
                // A database may store JSON keys in its own order: the same values are no change.
                if (self::sorted($settings) === self::sorted($locked->type_settings)) {
                    unset($changes['type_settings']);
                } else {
                    $changes['type_settings'] = $settings;
                }
            }
            $locked->forceFill(array_intersect_key($changes, array_flip(self::MUTABLE)));
            $locked->forceFill($this->fixedByType($locked->type, $locked->type_settings, $changes, $locked));
            $changed = array_keys($locked->getDirty());
            if ($changed === [] && $clientSecret === null) {
                return $locked;
            }
            // A stored secret belongs to the client and issuer that gave it, and a reference replaces it.
            if ($clientSecret !== null) {
                // Comparing the two would decrypt the old one, which a replaced application key can't read.
                $locked->client_secret = null;
                $locked->syncOriginalAttribute('client_secret');
                $locked->client_secret = $clientSecret;
                $changed[] = 'client_secret';
            } elseif ($locked->getRawOriginal('client_secret') !== null
                && ($locked->isDirty(['issuer', 'client_id']) || $locked->client_secret_reference !== null)) {
                $locked->client_secret = null;
                $changed[] = 'client_secret';
            }
            $this->assertWithinLimits($locked->issuer, $locked->client_secret_reference);
            if ($locked->isDirty('issuer')) {
                $this->assertIssuerUnclaimed($locked->issuer, (int) $locked->getKey());
                // Links record the issuer they were made under; changing it would orphan them.
                if (LinkedIdentity::query()->where('identity_provider_id', $locked->getKey())->exists()) {
                    throw ValidationException::withMessages(['issuer' => __('This provider has linked identities, so its issuer cannot change. Add a new provider instead.')]);
                }
            }
            $locked->revision++;
            $locked->tested_at = null;
            if ($locked->isDirty('enabled')) {
                if ($locked->enabled) {
                    $locked->reenabled_at = now();
                } else {
                    $guard = app(EmergencyAccessGuard::class);
                    if ($guard->requiredRuleExists() && $guard->localAdministrators($directory)->isEmpty()) {
                        throw ValidationException::withMessages(['enabled' => __('Designate a local emergency administrator before disabling this provider.')]);
                    }
                    $locked->disabled_at = now();
                    $locked->reenabled_at = null;
                    // A new outage starts with no renewals from an earlier incident.
                    LinkedIdentity::query()->where('identity_provider_id', $locked->id)->update(['outage_verified_at' => null]);
                    DB::afterCommit(static function () use ($locked): void {
                        foreach (config('auth-manager.security_alerts.recipients', []) as $recipient) {
                            try {
                                $locale = Locales::installation();
                                Mail::raw(__('An administrator disabled identity provider :provider. Review the configured fallback methods.', ['provider' => $locked->key], $locale),
                                    static fn ($message) => $message->to($recipient)->subject(__('Identity provider disabled', locale: $locale)));
                            } catch (\Throwable) {
                                Log::warning('Could not deliver the provider outage alert.', ['provider_id' => $locked->id]);
                            }
                        }
                    });
                }
            }
            $this->save($locked);
            $this->audit->provider($request, $actor, FederationAudit::EVENT_PROVIDER_UPDATED, $locked, $changed);

            return $locked;
        }, 3);
    }

    /**
     * Delete a provider no rule and no active link uses. Its retired links keep their issuer and
     * subject, so the pairs stay claimed and resolve to no account.
     */
    public function delete(Request $request, User $actor, IdentityProvider $provider): void
    {
        DB::transaction(function () use ($request, $actor, $provider): void {
            $this->administrators->actor($this->administrators->lockDirectory(), $actor, $request, recent: true);
            $locked = IdentityProvider::query()->whereKey($provider->getKey())->lockForUpdate()->firstOrFail();
            if (SignInRule::query()->where('identity_provider_id', $locked->getKey())->exists()) {
                throw ValidationException::withMessages(['provider' => __('Delete or move the sign-in rules that use this provider first.')]);
            }
            if (LinkedIdentity::query()->active()->where('identity_provider_id', $locked->getKey())->exists()) {
                throw ValidationException::withMessages(['provider' => __('Unlink the identities linked through this provider first, or disable it instead.')]);
            }
            // Explicit, not left to the foreign key, so every connection behaves alike.
            LinkedIdentity::query()->where('identity_provider_id', $locked->getKey())->update(['identity_provider_id' => null]);
            $locked->delete();
            $this->audit->provider($request, $actor, FederationAudit::EVENT_PROVIDER_DELETED, $locked, []);
        }, 3);
    }

    /** @return array<string, string>|null */
    private function typeSettings(string $key, mixed $input): ?array
    {
        $type = $this->types->find($key);
        if ($type === null) {
            throw ValidationException::withMessages(['type' => __('This release does not support this provider type.')]);
        }

        return $this->types->settings($type, $input);
    }

    /**
     * The issuer and callback policy to store: what the type fixes, or else what was given or is
     * already stored. A given value the type does not allow is refused, not replaced.
     *
     * @param  array<string, string>|null  $settings
     * @param  array<string, mixed>  $given
     * @return array<string, string>
     */
    private function fixedByType(string $key, ?array $settings, array $given, ?IdentityProvider $stored = null): array
    {
        $type = $this->types->find($key);
        if ($type === null) {
            return []; // A stored provider of a type this release lacks can still be disabled.
        }
        $values = [];
        foreach (['issuer' => $this->types->issuer($type, $settings), 'callback_issuer_policy' => $type->callbackIssuerPolicy()] as $name => $fixed) {
            $input = $given[$name] ?? null;
            if ($fixed !== null && $input !== null && $input !== $fixed) {
                throw ValidationException::withMessages([$name => __(':type providers always use :value.', ['type' => $type->label(), 'value' => $fixed])]);
            }
            $value = $fixed ?? $input ?? $stored?->getAttribute($name);
            if (! is_string($value) || $value === '') {
                throw ValidationException::withMessages([$name => $name === 'issuer' ? __('Enter the issuer.') : __('Choose how to check the callback issuer.')]);
            }
            $values[$name] = $value;
        }

        return $values;
    }

    /**
     * @param  array<string, string>|null  $settings
     * @return array<string, string>
     */
    private static function sorted(?array $settings): array
    {
        $settings ??= [];
        ksort($settings);

        return $settings;
    }

    private function assertWithinLimits(string $issuer, ?string $secretReference): void
    {
        $issuerRefusal = $this->limits->issuerRefusal($issuer);
        if ($issuerRefusal !== null) {
            throw ValidationException::withMessages(['issuer' => $issuerRefusal]);
        }
        $secretRefusal = $this->limits->secretReferenceRefusal($secretReference);
        if ($secretRefusal !== null) {
            throw ValidationException::withMessages(['client_secret_reference' => $secretRefusal]);
        }
    }

    /** Two providers with one issuer would make a callback ambiguous. */
    private function assertIssuerUnclaimed(string $issuer, ?int $own): void
    {
        $holder = IdentityProvider::query()->where('issuer', $issuer)->get(['id', 'issuer'])
            ->first(static fn (IdentityProvider $provider): bool => $provider->issuer === $issuer && (int) $provider->getKey() !== $own);
        if ($holder !== null) {
            throw ValidationException::withMessages(['issuer' => __('Another identity provider already has this issuer.')]);
        }
    }

    private function save(IdentityProvider $provider): void
    {
        try {
            $provider->save();
        } catch (UniqueConstraintViolationException) {
            throw ValidationException::withMessages(['key' => __('Another identity provider already uses this key or issuer.')]);
        }
    }
}
