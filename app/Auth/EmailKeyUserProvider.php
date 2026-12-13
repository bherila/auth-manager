<?php

namespace BWH\AuthManager\Auth;

use BWH\AuthManager\Models\User;
use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use SensitiveParameter;

/**
 * The Eloquent user provider, finding an account by its address the way the directory keeps
 * addresses unique: by {@see User::emailKey()}, so a sign-in or a password reset typed in any
 * capitalization reaches the one account, on every database.
 */
final class EmailKeyUserProvider extends EloquentUserProvider
{
    public const string DRIVER = 'auth-manager-users';

    /** @param  array<string, mixed>  $credentials */
    public function retrieveByCredentials(#[SensitiveParameter] array $credentials): ?Authenticatable
    {
        $email = $credentials['email'] ?? null;
        if (is_string($email) && is_a($this->model, User::class, true)) {
            $credentials['email'] = static fn (Builder $query) => $query->whereEmailKey($email);
        }

        return parent::retrieveByCredentials($credentials);
    }
}
