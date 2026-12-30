<?php

namespace BWH\AuthManager\Models;

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;

/**
 * A code that lets people join one application: up to `max_uses` people, until `expires_at`,
 * unless revoked. Only the hash of its normalized form is stored; `hint` is its first characters,
 * for telling codes apart. `owner`, when set, is who the people it admits were invited by.
 * `payload` is the application's own data, opaque to the provider and returned with admissions
 * and redemptions. `uses` counts the people who redeemed it ({@see ApplicationInviteCodeRedemption}).
 *
 * @property int $id
 * @property int $registered_application_id
 * @property string $code_hash
 * @property string $hint
 * @property string|null $label
 * @property int|null $owner
 * @property int $max_uses
 * @property int $uses
 * @property CarbonImmutable|null $expires_at
 * @property CarbonImmutable|null $revoked_at
 * @property int|null $revoked_by
 * @property int|null $created_by
 * @property array<string, mixed>|null $payload
 * @property bool $personal the owner made it and manages it
 * @property bool $generated the provider chose its text, so it cannot be guessed; a chosen one can
 * @property int|null $allowance_subject who paid for it from their invite allowance
 * @property CarbonImmutable|null $allowance_expires_at
 * @property CarbonImmutable|null $allowance_settled_at
 */
class ApplicationInviteCode extends Model
{
    public const UNAVAILABLE_REVOKED = 'revoked';

    public const UNAVAILABLE_EXPIRED = 'expired';

    public const UNAVAILABLE_USED_UP = 'used_up';

    public const UNAVAILABLE_APPLICATION = 'application_unavailable';

    /** Letters and digits; dashes and spaces are ignored, case does not matter. */
    public const PATTERN = '/^[A-Z0-9]{6,32}$/';

    private const MAX_TRIES_PER_DAY = 1500;

    /** Generated codes avoid characters that are easy to misread: no 0, O, 1, I or L. */
    private const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

    protected $fillable = ['registered_application_id', 'code_hash', 'hint', 'label', 'owner', 'max_uses', 'uses', 'expires_at', 'revoked_at', 'revoked_by', 'created_by', 'payload'];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return [
            'registered_application_id' => 'integer',
            'owner' => 'integer',
            'max_uses' => 'integer',
            'uses' => 'integer',
            'expires_at' => 'immutable_datetime',
            'revoked_at' => 'immutable_datetime',
            'revoked_by' => 'integer',
            'created_by' => 'integer',
            'payload' => 'array',
            'personal' => 'boolean',
            'generated' => 'boolean',
            'allowance_subject' => 'integer',
            'allowance_expires_at' => 'immutable_datetime',
            'allowance_settled_at' => 'immutable_datetime',
        ];
    }

    /**
     * Only administrative groups are personal links with a label. The single-use API
     * never accepts a label and must never manage a group, even one with one spot.
     *
     * @param  Builder<self>  $query
     */
    public function scopeReservedGroup(Builder $query): void
    {
        $query->where('personal', true)->whereNotNull('label');
    }

    /**
     * Single-use links this person made for this application.
     *
     * @param  Builder<self>  $query
     */
    public function scopePersonalTo(Builder $query, User $owner, RegisteredApplication $application): void
    {
        $query->where('personal', true)->whereNull('label')->where('owner', $owner->getKey())->where('registered_application_id', $application->getKey());
    }

    public static function normalize(string $code): string
    {
        return strtoupper((string) preg_replace('/[\s-]+/', '', $code));
    }

    public static function hashCode(string $normalized): string
    {
        return hash('sha256', 'invite-code:'.$normalized);
    }

    /** Twelve characters from a 31-letter alphabet, shown in groups of four: about 59 bits. */
    public static function generate(): string
    {
        $code = '';
        for ($i = 0; $i < 12; $i++) {
            $code .= self::ALPHABET[random_int(0, strlen(self::ALPHABET) - 1)];
        }

        return implode('-', str_split($code, 4));
    }

    /**
     * Record that this person redeemed the code, once: the first time spends a use and returns
     * true; again returns false and spends nothing. Call it on a row locked for update.
     */
    public function recordRedemption(User $person): bool
    {
        $redemption = ApplicationInviteCodeRedemption::query()->firstOrCreate(
            ['application_invite_code_id' => $this->getKey(), 'user_id' => $person->getKey()],
            ['redeemed_at' => now()],
        );
        if (! $redemption->wasRecentlyCreated) {
            return false;
        }
        $this->forceFill(['uses' => $this->uses + 1])->save();

        return true;
    }

    /**
     * How many times a day it may be entered by people not signed in: each try can send an email.
     * A link for one person allows a few retries; one for many, a few for each of them.
     */
    public function triesPerDay(): int
    {
        return min(self::MAX_TRIES_PER_DAY, max(20, 3 * $this->max_uses));
    }

    /** Whether this person has redeemed the code before. */
    public function redeemedBy(User $person): bool
    {
        return ApplicationInviteCodeRedemption::query()
            ->where('application_invite_code_id', $this->getKey())
            ->where('user_id', $person->getKey())
            ->exists();
    }

    /**
     * Whether redeeming the code gives something beyond admission: a code with a payload carries
     * the application's own entitlement, so a member who redeems it is recorded and spends a use.
     * A code without one only admits, and a member redeeming it spends nothing.
     */
    public function entitles(): bool
    {
        return $this->payload !== null;
    }

    /** Why the code cannot be used now, or null when it can. */
    public function unavailable(): ?string
    {
        return match (true) {
            $this->revoked_at !== null => self::UNAVAILABLE_REVOKED,
            $this->expires_at !== null && $this->expires_at->isPast() => self::UNAVAILABLE_EXPIRED,
            $this->uses >= $this->max_uses => self::UNAVAILABLE_USED_UP,
            default => null,
        };
    }
}
