<?php

namespace BWH\AuthManager\Services\Federation\ProviderTypes;

use BWH\AuthManager\Models\IdentityProvider;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\ValidationException;

/** The provider types this release supports. A type that is not here can be neither saved nor signed in through. */
final class ProviderTypes
{
    /** The setting that holds when the client secret stops working, for a type whose secrets expire. */
    public const string SECRET_EXPIRES_ON = 'client_secret_expires_on';

    /** @var array<string, ProviderType> */
    private readonly array $types;

    /** @param list<ProviderType>|null $types the release's own types when null */
    public function __construct(?array $types = null)
    {
        $byKey = [];
        foreach ($types ?? [new AuthManagerType, new GoogleType, new EntraType] as $type) {
            $byKey[$type->key()] = $type;
        }
        $this->types = $byKey;
    }

    public function find(string $key): ?ProviderType
    {
        return $this->types[$key] ?? null;
    }

    /** @return list<ProviderType> */
    public function all(): array
    {
        return array_values($this->types);
    }

    /** @return list<string> */
    public function keys(): array
    {
        return array_map('strval', array_keys($this->types));
    }

    /** @return list<array{key: string, label: string, issuer_template: string|null, callback_issuer_policy: string|null, automatic_linking: bool, fields: list<array<string, mixed>>}> */
    public function payload(): array
    {
        return array_map(static fn (ProviderType $type): array => [
            'key' => $type->key(),
            'label' => $type->label(),
            'issuer_template' => $type->issuerTemplate(),
            'callback_issuer_policy' => $type->callbackIssuerPolicy(),
            'automatic_linking' => $type->linksAutomatically(),
            'fields' => array_map(static fn (ProviderField $field): array => $field->payload(), $type->fields()),
        ], $this->all());
    }

    /**
     * The settings to store for a type: exactly the fields it declares, or null when it has none.
     * An undeclared name is refused, not dropped.
     *
     * @return array<string, string>|null
     *
     * @throws ValidationException
     */
    public function settings(ProviderType $type, mixed $input): ?array
    {
        $fields = $type->fields();
        $input ??= [];
        if ($fields === []) {
            if ($input !== []) {
                throw ValidationException::withMessages(['type_settings' => __(':type providers have no settings of their own.', ['type' => $type->label()])]);
            }

            return null;
        }
        $rules = ['type_settings' => ['array:'.implode(',', array_map(static fn (ProviderField $field): string => $field->name, $fields))]];
        $names = [];
        foreach ($fields as $field) {
            $rules['type_settings.'.$field->name] = [$field->required ? 'required' : 'nullable', 'string', 'max:'.$field->maxLength, ...$field->rules];
            $names['type_settings.'.$field->name] = lcfirst($field->label);
        }
        Validator::make(['type_settings' => $input], $rules, [], $names)->validate();

        $settings = [];
        foreach ($fields as $field) {
            $value = $input[$field->name] ?? null;
            if (is_string($value) && $value !== '') {
                $settings[$field->name] = $value;
            }
        }

        return $settings === [] ? null : $settings;
    }

    /**
     * The issuer a type fixes for these settings, or null when the administrator enters it.
     *
     * @param  array<string, string>|null  $settings
     */
    public function issuer(ProviderType $type, ?array $settings): ?string
    {
        $template = $type->issuerTemplate();
        if ($template === null) {
            return null;
        }
        $values = [];
        foreach ($settings ?? [] as $name => $value) {
            $values['{'.$name.'}'] = $value;
        }

        return strtr($template, $values);
    }

    /** Whether a provider's type is supported and everything stored still fits it. */
    public function supports(IdentityProvider $provider): bool
    {
        return $this->accepts($provider->type, $provider->type_settings, $provider->issuer, $provider->callback_issuer_policy);
    }

    public function accepts(string $key, mixed $settings, string $issuer, string $callbackIssuerPolicy): bool
    {
        $type = $this->find($key);
        if ($type === null) {
            return false;
        }
        try {
            $settings = $this->settings($type, $settings);
        } catch (ValidationException) {
            return false;
        }

        return ($this->issuer($type, $settings) ?? $issuer) === $issuer
            && ($type->callbackIssuerPolicy() ?? $callbackIssuerPolicy) === $callbackIssuerPolicy;
    }

    /** The day a provider's client secret stops working, `YYYY-MM-DD`, when its type records one. */
    public function secretExpiresOn(IdentityProvider $provider): ?string
    {
        $date = $provider->type_settings[self::SECRET_EXPIRES_ON] ?? null;

        return is_string($date) && $date !== '' ? $date : null;
    }
}
