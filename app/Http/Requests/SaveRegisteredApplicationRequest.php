<?php

namespace BWH\AuthManager\Http\Requests;

use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Support\AuthManagerProfile;
use Closure;
use Illuminate\Contracts\Validation\Validator;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Http\Exceptions\HttpResponseException;
use Illuminate\Validation\Rule;
use InvalidArgumentException;

class SaveRegisteredApplicationRequest extends FormRequest
{
    public function authorize(): bool
    {
        return $this->user()?->canLogin() && $this->user()?->hasRole('admin');
    }

    protected function prepareForValidation(): void
    {
        if (! $this->expectsJson() && ! $this->filled('client_ids')) {
            $this->merge(['client_ids' => []]);
        }
    }

    protected function failedValidation(Validator $validator): void
    {
        // The registry form posts to an /api/* URL, which the exception handler always
        // renders as JSON. A browser submission needs the redirect the page repopulates from.
        if (! $this->expectsJson()) {
            throw new HttpResponseException(redirect()->route('auth-manager.admin.applications')
                ->withErrors($validator)->withInput($this->except('_token')));
        }

        parent::failedValidation($validator);
    }

    public function rules(): array
    {
        return self::rulesFor($this->route('application') === null);
    }

    /**
     * The registry's rules, shared with the host's `auth-manager:application` command.
     *
     * @return array<string, mixed>
     */
    public static function rulesFor(bool $creating): array
    {
        return [
            'key' => $creating
                ? ['required', 'string', 'max:'.RegisteredApplication::KEY_MAX_LENGTH, 'regex:'.RegisteredApplication::KEY_PATTERN, Rule::unique(RegisteredApplication::class, 'key')]
                : ['prohibited'],
            'name' => ['required', 'string', 'max:255'],
            'launch_url' => ['required', 'string', 'max:2048', function (string $attribute, mixed $value, Closure $fail): void {
                try {
                    AuthManagerProfile::validatedAbsoluteUrl($value, 'Launch URL');
                    if (strtolower((string) parse_url($value, PHP_URL_SCHEME)) !== 'https') {
                        throw new InvalidArgumentException;
                    }
                } catch (InvalidArgumentException) {
                    $fail(__('The launch URL must be an absolute HTTPS URL without credentials, query, or fragment.'));
                }
            }],
            'icon_url' => ['nullable', 'string', 'max:2048', function (string $attribute, mixed $value, Closure $fail): void {
                try {
                    AuthManagerProfile::validatedAbsoluteUrl($value, 'Icon URL');
                    if (strtolower((string) parse_url($value, PHP_URL_SCHEME)) !== 'https') {
                        throw new InvalidArgumentException;
                    }
                } catch (InvalidArgumentException) {
                    $fail(__('The icon URL must be an absolute HTTPS URL without credentials, query, or fragment.'));
                }
            }],
            'enabled' => ['required', 'boolean'],
            'client_ids' => ['present', 'array', 'max:100'],
            'client_ids.*' => ['required', 'string', 'uuid', 'distinct'],
        ];
    }
}
