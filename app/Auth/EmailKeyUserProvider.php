<?php

namespace BWH\AuthManager\Auth;

use BWH\AuthManager\Models\User;
use Closure;
use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Support\Arrayable;
use SensitiveParameter;

/**
 * The Eloquent user provider, finding an account by its address the way the directory keeps
 * addresses unique: by {@see User::emailKey()}, so a sign-in or a password reset typed in any
 * capitalization reaches the one account, on every database.
 */
final class EmailKeyUserProvider extends EloquentUserProvider
{
    public const string DRIVER = 'auth-manager-users';

    /**
     * The account whose current address has the key ({@see User::firstHoldingEmail()}); any
     * other credential narrows the query as the Eloquent provider does.
     *
     * @param  array<string, mixed>  $credentials
     */
    public function retrieveByCredentials(#[SensitiveParameter] array $credentials): ?Authenticatable
    {
        $email = $credentials['email'] ?? null;
        if (! is_string($email) || ! is_a($this->model, User::class, true)) {
            return parent::retrieveByCredentials($credentials);
        }

        $query = $this->newModelQuery();
        foreach ($credentials as $key => $value) {
            if ($key === 'email' || str_contains($key, 'password')) {
                continue;
            }
            if (is_array($value) || $value instanceof Arrayable) {
                $query->whereIn($key, $value);
            } elseif ($value instanceof Closure) {
                $value($query);
            } else {
                $query->where($key, $value);
            }
        }

        return User::firstHoldingEmail($query, $email);
    }
}
