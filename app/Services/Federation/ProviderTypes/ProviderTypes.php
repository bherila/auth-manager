<?php

namespace BWH\AuthManager\Services\Federation\ProviderTypes;

use BWH\AuthManager\Models\IdentityProvider;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\ValidationException;

/** The provider types this release supports. A type that is not here can be neither saved nor signed in through. */
final class ProviderTypes
{
    /** @var array<string, ProviderType> */
    private readonly array $types;

    /** @param list<ProviderType>|null $types the release's own types when null */
    public function __construct(?array $types = null)
    {
        $byKey = [];
        foreach ($types ?? [new AuthManagerType] as $type) {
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

    /** @return list<array{key: string, label: string, fields: list<array<string, mixed>>}> */
    public function payload(): array
    {
        return array_map(static fn (ProviderType $type): array => [
            'key' => $type->key(),
            'label' => $type->label(),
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
                throw ValidationException::withMessages(['type_settings' => $type->label().' providers have no settings of their own.']);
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

    /** Whether a provider's type is supported and its stored settings still satisfy it. */
    public function supports(IdentityProvider $provider): bool
    {
        return $this->accepts($provider->type, $provider->type_settings);
    }

    public function accepts(string $key, mixed $settings): bool
    {
        $type = $this->find($key);
        if ($type === null) {
            return false;
        }
        try {
            $this->settings($type, $settings);

            return true;
        } catch (ValidationException) {
            return false;
        }
    }
}
