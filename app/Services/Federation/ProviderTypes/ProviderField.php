<?php

namespace BWH\AuthManager\Services\Federation\ProviderTypes;

/** One value a provider type needs from an administrator, kept in `identity_providers.type_settings`. */
final readonly class ProviderField
{
    /**
     * @param  list<mixed>  $rules  validation beyond a bounded string; never a rule that reads the network
     * @param  'text'|'date'  $input  how the administrator's form asks for it; a date is `YYYY-MM-DD`
     */
    public function __construct(
        public string $name,
        public string $label,
        public string $help = '',
        public bool $required = true,
        public int $maxLength = 191,
        public string $placeholder = '',
        public array $rules = [],
        public string $input = 'text',
    ) {}

    /** @return array{name: string, label: string, help: string, required: bool, max_length: int, placeholder: string, input: string} */
    public function payload(): array
    {
        return [
            'name' => $this->name,
            'label' => $this->label,
            'help' => $this->help,
            'required' => $this->required,
            'max_length' => $this->maxLength,
            'placeholder' => $this->placeholder,
            'input' => $this->input,
        ];
    }
}
