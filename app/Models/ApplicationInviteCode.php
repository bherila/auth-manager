<?php

namespace BWH\AuthManager\Models;

use Illuminate\Database\Eloquent\Model;

/**
 * A code that lets people join one application: up to `max_uses` people, until `expires_at`,
 * unless revoked. Only the hash of its normalized form is stored; `hint` is its first characters,
 * for telling codes apart. `owner`, when set, is who the people it admits were invited by.
 * `payload` is the application's own data, opaque to the provider and returned with admissions.
 *
 * @property int $id
 * @property int $registered_application_id
 * @property string $code_hash
 * @property string $hint
 * @property string|null $label
 * @property int|null $owner
 * @property int $max_uses
 * @property int $uses
 * @property \Carbon\CarbonImmutable|null $expires_at
 * @property \Carbon\CarbonImmutable|null $revoked_at
 * @property int|null $revoked_by
 * @property int|null $created_by
 * @property array<string, mixed>|null $payload
 */
class ApplicationInviteCode extends Model
{
    public const UNAVAILABLE_REVOKED = 'revoked';

    public const UNAVAILABLE_EXPIRED = 'expired';

    public const UNAVAILABLE_USED_UP = 'used_up';

    public const UNAVAILABLE_APPLICATION = 'application_unavailable';

    /** Letters and digits; dashes and spaces are ignored, case does not matter. */
    public const PATTERN = '/^[A-Z0-9]{6,32}$/';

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
        ];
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
