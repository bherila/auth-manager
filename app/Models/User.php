<?php

namespace BWH\AuthManager\Models;

use BWH\AuthManager\Database\Factories\UserFactory;
use BWH\AuthManager\Support\EmailAddressMatch;
use BWH\AuthManager\Support\Locales;
use BWH\AuthManager\Support\ProviderSubjects;
use BWH\AuthManager\Support\SignInApplicationContext;
use BWH\AuthManager\Support\TestLoginAddresses;
use Carbon\CarbonImmutable;
use Carbon\CarbonInterface;
use Illuminate\Contracts\Translation\HasLocalePreference;
use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\UseFactory;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\SoftDeletes;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;
use Laravel\Passport\Contracts\OAuthenticatable;
use Laravel\Passport\HasApiTokens;
use RuntimeException;

#[Fillable(['name', 'email', 'password', 'user_role', 'disabled_at', 'last_login_date'])]
#[Hidden(['password', 'password_removed_at', 'remember_token', 'is_test_login', 'test_login_expires_at', 'email_key', 'mailbox_key', 'merged_into_id'])]
#[UseFactory(UserFactory::class)]
class User extends Authenticatable implements HasLocalePreference, OAuthenticatable
{
    /** @use HasFactory<UserFactory> */
    use HasApiTokens, HasFactory, Notifiable, SoftDeletes;

    protected static function booted(): void
    {
        static::saving(static function (User $user): void {
            // All explicit password setters (including broker and administrator reset) restore sign-in.
            if ($user->isDirty('password') && $user->password_removed_at !== null && ! $user->isDirty('password_removed_at')) {
                $user->password_removed_at = null;
            }
            if ($user->exists && $user->isDirty('is_test_login')) {
                throw ValidationException::withMessages(['user' => __('Existing identities cannot be converted to or from test logins.')]);
            }
            if ($user->isTestLogin() && $user->hasRole('admin')
                && (! $user->exists || $user->isDirty('user_role') || $user->isDirty('is_test_login'))) {
                throw ValidationException::withMessages(['user' => __('Test logins cannot hold provider-administrator authority.')]);
            }
            if ($user->isTestLogin() && $user->isDirty('email') && ! TestLoginAddresses::allows((string) $user->email)) {
                throw ValidationException::withMessages(['email' => __('Test logins must keep an allowed synthetic email address.')]);
            }
            // Applications are bound to the subject; changing it would hand one person's
            // bindings to whoever is given the old value, or detach them all.
            if ($user->exists && $user->isDirty('subject') && $user->getOriginal('subject') !== null) {
                throw new RuntimeException('A provider subject never changes once issued.');
            }
            // A bounce is about the address it went to: a new address, or proof that mail reaches
            // this one, ends it (docs/mail-delivery.md).
            if ($user->exists && $user->email_bounced_at !== null
                && ($user->isDirty('email') || ($user->isDirty('email_verified_at') && $user->email_verified_at !== null))) {
                $user->email_bounced_at = null;
            }
            // Proof is of one address; a new one has none yet.
            if ($user->exists && $user->isDirty('email')) {
                $user->email_proven_at = null;
            }
            // One address, one account, however it is capitalized (docs/account-management-contract.md).
            // On every save, so a key the previous release left missing or stale is repaired.
            if (array_key_exists('email', $user->attributes)) {
                $user->attributes['email_key'] = self::emailKey((string) $user->attributes['email']);
                $user->attributes['mailbox_key'] = self::mailboxKey((string) $user->attributes['email']);
            }
        });

        // Reset tokens are found by address alone, so an outstanding link must not outlive the
        // address it was sent to, or it would work on whoever is given that address next.
        static::updated(static function (User $user): void {
            if ($user->wasChanged('email')) {
                $user->getConnection()->table('password_reset_tokens')
                    ->whereIn('email', [$user->getOriginal('email'), $user->email])
                    ->delete();
            }
        });
    }

    /**
     * The subject relying applications know this account by. Never the row id: a restore or a
     * copy can reissue an id, and an opaque subject cannot be guessed from one. An account the
     * previous release created while the column was being added has none yet and is still known
     * by its id, exactly as before.
     */
    public function providerSubject(): string
    {
        $subject = $this->attributes['subject'] ?? null;

        return is_string($subject) && $subject !== '' ? $subject : (string) $this->getKey();
    }

    /**
     * The form of an address two accounts may never share: trimmed and lower-cased, so
     * `Person@Example.test` and `person@example.test` are one account on every database,
     * whatever its collation. The address itself is kept as entered.
     */
    public static function emailKey(string $email): string
    {
        return mb_strtolower(trim($email));
    }

    /**
     * The mailbox behind an address whose provider delivers several spellings to one mailbox, or
     * null when only the address itself says. Gmail ignores dots before the `@` and answers for
     * googlemail.com. A `+tag` is kept: it reaches the same mailbox, but people use it to hold
     * separate accounts on purpose.
     */
    public static function mailboxKey(string $email): ?string
    {
        $key = self::emailKey($email);
        $at = strrpos($key, '@');
        if ($at === false || ! in_array(substr($key, $at + 1), ['gmail.com', 'googlemail.com'], true)) {
            return null;
        }
        [$name, $tag] = array_pad(explode('+', substr($key, 0, $at), 2), 2, null);
        $name = str_replace('.', '', $name);

        return $name === '' ? null : $name.($tag === null ? '' : '+'.$tag).'@gmail.com';
    }

    /**
     * The account a person means by `$email`: the one that holds it, else the only one whose
     * mailbox it reaches ({@see mailboxKey()}), and for an account that was merged, the one kept
     * (docs/identity-merges.md). This only identifies the account. It proves nothing: codes and
     * reset links still go to that account's own address.
     *
     * @param  Builder<User>  $query
     */
    public static function reachedBy(Builder $query, string $email): ?self
    {
        $user = self::firstHoldingEmail(clone $query, $email);
        if ($user === null) {
            $holders = self::mailboxHolders(clone $query, $email);

            return count($holders) === 1 ? (clone $query)->whereKey($holders[0])->first() : null;
        }

        return $user->isMerged() ? (clone $query)->whereKey($user->getAttribute('merged_into_id'))->first() : $user;
    }

    /**
     * The accounts that `$email`'s mailbox leads to, counting a merged account as the one kept.
     *
     * @param  Builder<User>  $query
     * @return list<int>
     */
    public static function mailboxHolders(Builder $query, string $email): array
    {
        $mailbox = self::mailboxKey($email);

        return $mailbox === null ? [] : array_values($query->where('mailbox_key', $mailbox)->get()
            ->map(static fn (self $user): int => (int) ($user->getAttribute('merged_into_id') ?? $user->getKey()))->unique()->all());
    }

    /** Whether this account was merged into another and is kept only to hold its address and subject. */
    public function isMerged(): bool
    {
        return ($this->attributes['merged_into_id'] ?? null) !== null;
    }

    /**
     * Accounts that hold the address, or its key, apart from capitalization: the account whose
     * key matches, and any whose address matches while its key is missing or stale. The previous
     * release, serving while this release's migration runs, writes accounts without a key and
     * changes addresses without updating it; those keys are repaired at the next save, and a
     * later release recomputes them all and drops the address branch.
     *
     * A candidate set: a stale key still names an account's former address. That is right for
     * "is this address taken" (the unique index still holds the key), but a lookup of the person
     * an address belongs to must use {@see firstHoldingEmail()}, which keeps only an account
     * whose current address has the key.
     *
     * @param  Builder<User>  $query
     */
    public function scopeWhereEmailKey(Builder $query, string $email): void
    {
        self::constrainToEmailKey($query, $email);
    }

    /**
     * The account among `$query`'s that holds `$email` now, compared by {@see emailKey()} in PHP,
     * so neither a stale key nor a database's own lower-casing decides it.
     *
     * @param  Builder<User>  $query
     */
    public static function firstHoldingEmail(Builder $query, string $email): ?self
    {
        // Use the unique index on the common path. Only a missing or stale key
        // needs a scan of current addresses during a rolling upgrade.
        $key = self::emailKey($email);
        $user = (clone $query)->where('email_key', $key)->first();
        if ($user !== null && self::emailKey((string) $user->email) === $key) {
            return $user;
        }

        return self::holdingEmail($query, $email)->first();
    }

    /**
     * Every account among `$query`'s that holds `$email` now, in id order.
     *
     * @param  Builder<User>  $query
     * @return Collection<int, User>
     */
    public static function holdingEmail(Builder $query, string $email): Collection
    {
        $key = self::emailKey($email);

        return $query->whereEmailKey($email)->orderBy($query->getModel()->getQualifiedKeyName())->get()
            ->filter(static fn (User $user): bool => self::emailKey((string) $user->email) === $key)
            ->values();
    }

    /**
     * {@see scopeWhereEmailKey()} for a query on the `users` table that is not built from this
     * model, such as another connection's or a raw import's.
     *
     * @template TQuery of Builder<User>|QueryBuilder
     *
     * @param  TQuery  $query
     * @return TQuery
     */
    public static function constrainToEmailKey(Builder|QueryBuilder $query, string $email): Builder|QueryBuilder
    {
        [$sql, $bindings] = EmailAddressMatch::predicate($query->getConnection(), 'email', $email);

        return $query->where(fn (Builder|QueryBuilder $inner) => $inner
            ->where('email_key', self::emailKey($email))
            ->orWhereRaw($sql, $bindings));
    }

    /**
     * Accounts holding exactly this subject. Callers compare providerSubject() afterwards, so a
     * database's collation or numeric coercion can never stand in for an exact match.
     *
     * @param  Builder<User>  $query
     */
    public function scopeWhereProviderSubject(Builder $query, string $subject): void
    {
        if (! ProviderSubjects::valid($subject)) {
            $query->whereRaw('1 = 0');

            return;
        }
        $query->where(fn (Builder $inner) => $inner->where('subject', $subject)
            ->when(ProviderSubjects::canonicalId($subject), fn (Builder $legacy) => $legacy
                ->orWhere(fn (Builder $unassigned) => $unassigned->whereNull('subject')->whereKey((int) $subject))));
    }

    /**
     * Insert the account and issue its subject in one transaction, so no account is ever left
     * known by anything but the subject it was issued, and a refused subject leaves no row.
     *
     * A subject carried from another instance (set with forceFill) is kept; otherwise the
     * instance's generator decides (ProviderSubjects::forNewAccount()), and without one the
     * account takes its own id. Either way a subject a deleted identity held is refused, as is an
     * all-digit subject other than the account's own id.
     *
     * @param  Builder<User>  $query
     */
    protected function performInsert(Builder $query): bool
    {
        return $this->getConnection()->transaction(function () use ($query): bool {
            if (($this->attributes['subject'] ?? null) === '') {
                $this->attributes['subject'] = null;
            }
            $this->attributes['subject'] ??= app(ProviderSubjects::class)->forNewAccount();
            $subject = $this->attributes['subject'] ?? null;
            if ($subject !== null && (! ProviderSubjects::valid($subject) || app(ProviderSubjects::class)->retired($subject, $this->getConnection()))) {
                throw new RuntimeException('That provider subject cannot be issued.');
            }

            if (! parent::performInsert($query)) {
                return false;
            }

            $own = (string) $this->getKey();
            if ($subject === null) {
                if (app(ProviderSubjects::class)->retired($own, $this->getConnection())) {
                    throw new RuntimeException('This account\'s id was issued to a deleted identity; it cannot be a subject again.');
                }
                $this->newQueryWithoutScopes()->toBase()->where($this->getKeyName(), $this->getKey())->update(['subject' => $own]);
                $this->attributes['subject'] = $own;
            } elseif (ProviderSubjects::numeric($subject) && $subject !== $own) {
                throw new RuntimeException('An all-digit provider subject must be the account\'s own id.');
            }

            return true;
        });
    }

    /**
     * Where auth-laravel's passkey and two-factor sign-ins return the person: the page they
     * asked for; else the application this sign-in was started for, through sign-in-return
     * (SignInApplicationContext); else this provider's home, below the prefix when embedded.
     */
    public function getLoginRedirectUrl(): string
    {
        $intended = session()->pull('url.intended');

        return is_string($intended) && $intended !== '' ? $intended : app(SignInApplicationContext::class)->landingUrl(request());
    }

    /** The language of this provider's email to the person: the one they chose, or null for the sender's. */
    public function preferredLocale(): ?string
    {
        return Locales::match($this->getAttribute('locale'));
    }

    /**
     * Keep the language the person chose. Outside the model's own save: it says nothing about the
     * identity, so it does not touch the revision an administrator's open page was read at. A
     * release that runs before its migration signs people in all the same.
     */
    public function rememberLocale(string $locale): void
    {
        if ($this->getAttribute('locale') === $locale) {
            return;
        }
        rescue(fn () => $this->newQueryWithoutScopes()->toBase()->where($this->getKeyName(), $this->getKey())->update(['locale' => $locale]), report: false);
        $this->setAttribute('locale', $locale);
        $this->syncOriginalAttribute('locale');
    }

    /**
     * Get the attributes that should be cast.
     *
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
            'email_bounced_at' => 'datetime',
            'email_proven_at' => 'datetime',
            'email_confirmation_required_at' => 'datetime',
            'last_login_date' => 'datetime',
            'disabled_at' => 'datetime',
            'credential_version' => 'integer',
            'is_test_login' => 'boolean',
            'test_login_expires_at' => 'immutable_datetime',
            'password_removed_at' => 'datetime',
            'password' => 'hashed',
        ];
    }

    /**
     * Whether the account holds the named role.
     *
     * Roles are a comma-separated list in `user_role` and are always lowercase.
     */
    public function hasRole(string $role): bool
    {
        return in_array(strtolower($role), $this->roleNames(), true);
    }

    /**
     * @return list<string>
     */
    public function roleNames(): array
    {
        $raw = (string) ($this->attributes['user_role'] ?? '');

        return array_values(array_unique(array_filter(array_map(
            static fn (string $value): string => strtolower(trim($value)),
            explode(',', $raw),
        ))));
    }

    /**
     * Whether the account may authenticate at all.
     *
     * This is the account-status gate, not an authorization decision: it answers
     * "is this account enabled", and nothing about what the account may reach in
     * any particular application. Relying applications resolve their own
     * permissions; this service deliberately does not model their vocabulary.
     */
    public function canLogin(): bool
    {
        return ($this->attributes['deleted_at'] ?? null) === null
            && ! $this->isMerged()
            && ($this->attributes['disabled_at'] ?? null) === null
            && ($this->hasRole('user') || $this->hasRole('admin'))
            && (! $this->isTestLogin() || (! $this->hasRole('admin') && ! $this->testLoginHasExpired()
                && TestLoginAddresses::allows((string) $this->email)));
    }

    public function isTestLogin(): bool
    {
        return (bool) $this->getAttribute('is_test_login');
    }

    /** The provider's deadline remains UTC even inside a host with another timezone. */
    protected function testLoginExpiresAt(): Attribute
    {
        return Attribute::make(
            get: static fn (mixed $value): ?CarbonImmutable => $value === null ? null : CarbonImmutable::parse($value, 'UTC')->utc(),
            set: static fn (mixed $value): ?string => $value === null ? null : CarbonImmutable::parse($value, 'UTC')->utc()->format('Y-m-d H:i:s'),
        );
    }

    /** A flagged identity without a valid future deadline always fails closed. */
    public function testLoginHasExpired(): bool
    {
        if (! $this->isTestLogin()) {
            return false;
        }
        try {
            $expiry = $this->getAttribute('test_login_expires_at');
        } catch (InvalidArgumentException) {
            return true;
        }

        return ! $expiry instanceof CarbonInterface || $expiry->lessThanOrEqualTo(now());
    }
}
