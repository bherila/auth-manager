<?php

namespace BWH\AuthManager\Services\AccessLists;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Services\ProviderAdministrators;
use Carbon\CarbonInterface;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use SensitiveParameter;

/**
 * Invite codes (docs/application-access-lists.md, "Invite codes"). An administrator creates one
 * for an application whose access list is active. Someone signed in redeems it at once; anyone
 * else gives an email address and receives an invitation there, and the code is spent when they
 * accept it, so the address is proven before an account exists. Either way the person gets a
 * person entry with source `code` and an admission that names the code's owner as their inviter.
 */
class InviteCodes
{
    public const EVENT_CREATED = 'invite_code_created';

    public const EVENT_REVOKED = 'invite_code_revoked';

    public const EVENT_REDEEMED = 'invite_code_redeemed';

    public const EVENT_REJECTED = 'invite_code_rejected';

    /** At most this many uses per code. */
    public const MAX_USES = 100000;

    /** The application's payload, encoded, is at most this many bytes. */
    public const MAX_PAYLOAD_BYTES = 2048;

    public function __construct(
        private readonly ProviderAdministrators $administrators,
        private readonly InviteAuthority $invites,
        private readonly OAuthClientGrantService $grants,
        private readonly AccessInvitationService $invitations,
        private readonly ApplicationAccessLists $lists,
    ) {}

    /**
     * Create a code, generated unless one is chosen. The code itself is returned only now.
     *
     * @param  array<string, mixed>|null  $payload
     * @return array{code: ApplicationInviteCode, plaintext: string}
     */
    public function create(Request $request, User $actor, RegisteredApplication $application, #[SensitiveParameter] ?string $chosen, ?string $label, int $maxUses, ?CarbonInterface $expiresAt, ?int $owner, ?array $payload): array
    {
        $plaintext = $chosen ?? ApplicationInviteCode::generate();
        $normalized = ApplicationInviteCode::normalize($plaintext);
        if (preg_match(ApplicationInviteCode::PATTERN, $normalized) !== 1) {
            throw ValidationException::withMessages(['code' => 'A code is 6 to 32 letters and digits; dashes and spaces are ignored.']);
        }
        if ($payload !== null && strlen((string) json_encode($payload)) > self::MAX_PAYLOAD_BYTES) {
            throw ValidationException::withMessages(['payload' => 'The payload is too large.']);
        }

        try {
            $code = DB::transaction(function () use ($request, $actor, $application, $normalized, $label, $maxUses, $expiresAt, $owner, $payload): ApplicationInviteCode {
                $users = $this->administrators->lockDirectory();
                $this->administrators->actor($users, $actor, $request);
                if (! $application->fresh()?->hasActiveAccessList()) {
                    throw ValidationException::withMessages(['application' => 'Invite codes need the application\'s access list to be active.']);
                }
                if ($owner !== null) {
                    $person = $users->first(static fn (User $user): bool => (int) $user->getKey() === $owner);
                    abort_unless($person instanceof User && ! $person->trashed(), 404);
                }
                $code = ApplicationInviteCode::query()->create([
                    'registered_application_id' => $application->getKey(),
                    'code_hash' => ApplicationInviteCode::hashCode($normalized),
                    'hint' => substr($normalized, 0, 4),
                    'label' => $label,
                    'owner' => $owner,
                    'max_uses' => $maxUses,
                    'expires_at' => $expiresAt,
                    'created_by' => $actor->getKey(),
                    'payload' => $payload,
                ]);
                $this->record($request, $actor, self::EVENT_CREATED, $application, $code, ['max_uses' => $maxUses, 'owner' => $owner === null ? null : (string) $owner]);

                return $code;
            }, 3);
        } catch (UniqueConstraintViolationException) {
            throw ValidationException::withMessages(['code' => 'That code is taken. Choose another.']);
        }

        return ['code' => $code, 'plaintext' => $plaintext];
    }

    public function revoke(Request $request, User $actor, RegisteredApplication $application, ApplicationInviteCode $code): ApplicationInviteCode
    {
        return DB::transaction(function () use ($request, $actor, $application, $code): ApplicationInviteCode {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actor($users, $actor, $request);
            $locked = ApplicationInviteCode::query()->lockForUpdate()->findOrFail($code->getKey());
            abort_unless($locked->registered_application_id === (int) $application->getKey(), 404);
            if ($locked->revoked_at === null) {
                $locked->forceFill(['revoked_at' => now(), 'revoked_by' => $actor->getKey()])->save();
                $this->record($request, $actor, self::EVENT_REVOKED, $application, $locked, ['uses' => $locked->uses]);
            }

            return $locked;
        }, 3);
    }

    /**
     * The usable code with this text, with its application, or why there is none: one answer for a
     * code that does not exist and one that cannot be used, so redeeming reveals no more.
     *
     * @return array{0: ?ApplicationInviteCode, 1: ?RegisteredApplication}
     */
    public function find(#[SensitiveParameter] string $plaintext, bool $lock = false): array
    {
        $normalized = ApplicationInviteCode::normalize($plaintext);
        if (preg_match(ApplicationInviteCode::PATTERN, $normalized) !== 1) {
            return [null, null];
        }
        $code = ApplicationInviteCode::query()->where('code_hash', ApplicationInviteCode::hashCode($normalized))
            ->when($lock, fn ($query) => $query->lockForUpdate())->first();
        $application = $code === null ? null : RegisteredApplication::query()->whereKey($code->registered_application_id)->where('enabled', true)->first();
        if (! $code instanceof ApplicationInviteCode || ! $application instanceof RegisteredApplication
            || ! $application->hasActiveAccessList() || $code->unavailable() !== null || ! $this->ownerMayInvite($code, $application)) {
            return [null, null];
        }

        return [$code, $application];
    }

    /**
     * Someone signed in redeems a code: the use is spent and they are allowed now. A person the
     * list already allows spends nothing; one an administrator denied stays denied.
     *
     * @return array{application: RegisteredApplication, admitted: bool}
     *
     * @throws ValidationException
     */
    public function redeem(Request $request, User $person, #[SensitiveParameter] string $plaintext): array
    {
        return DB::transaction(function () use ($request, $person, $plaintext): array {
            [$code, $application] = $this->find($plaintext, lock: true);
            if ($code === null || $application === null) {
                $this->reject($request, $person);
            }
            if ($this->lists->allows($person, $application)) {
                return ['application' => $application, 'admitted' => false];
            }
            $denied = $this->lists->matching($person, $application)->contains('effect', ApplicationAccessEntry::EFFECT_DENY);
            if ($denied || $person->isTestLogin()) {
                $this->reject($request, $person);
            }
            $code->forceFill(['uses' => $code->uses + 1])->save();
            foreach ($this->lists->clientIds($application) as $clientId) {
                $this->grants->grant((string) $person->getKey(), $clientId, ApplicationAccessEntry::SOURCE_CODE, $code->owner, (string) $code->getKey());
            }
            $this->record($request, $person, self::EVENT_REDEEMED, $application, $code, ['signed_in' => true], $person);

            return ['application' => $application, 'admitted' => true];
        }, 3);
    }

    /**
     * Someone not signed in gives an address: an invitation goes there. Whether the address has an
     * account changes nothing they can see.
     *
     * @throws ValidationException
     */
    public function request(Request $request, #[SensitiveParameter] string $plaintext, string $email): RegisteredApplication
    {
        [$code, $application] = $this->find($plaintext);
        if ($code === null || $application === null) {
            $this->reject($request, null);
        }
        if (! AccessInvitationService::mailDelivers()) {
            throw ValidationException::withMessages(['code' => 'Email is not available right now, so this code cannot be used. Try again later.']);
        }
        $this->invitations->createFromCode($request, $code, $application, $email);

        return $application;
    }

    private function ownerMayInvite(ApplicationInviteCode $code, RegisteredApplication $application): bool
    {
        if ($code->owner === null) {
            return true;
        }
        $owner = User::query()->find($code->owner);

        return $owner instanceof User && $owner->canLogin() && $this->invites->permits($owner, $application);
    }

    /** @throws ValidationException */
    private function reject(Request $request, ?User $person): never
    {
        AuthAuditLog::create([
            'user_id' => $person?->getKey(),
            'event' => self::EVENT_REJECTED,
            'auth_method' => 'invite_code',
            'succeeded' => false,
            'ip_address' => ClientIp::resolve($request),
            'user_agent' => $request->userAgent(),
            'metadata' => [],
        ]);

        throw ValidationException::withMessages(['code' => 'That code is not valid. Check it and try again.']);
    }

    /** @param array<string, mixed> $metadata */
    private function record(Request $request, User $actor, string $event, RegisteredApplication $application, ApplicationInviteCode $code, array $metadata, ?User $person = null): void
    {
        AuthAuditLog::create([
            'user_id' => $person?->getKey(),
            'acting_user_id' => $actor->getKey(),
            'event' => $event,
            'auth_method' => $person === null ? 'admin' : 'invite_code',
            'succeeded' => true,
            'ip_address' => ClientIp::resolve($request),
            'user_agent' => $request->userAgent(),
            'session_id' => $request->hasSession() ? $request->session()->getId() : null,
            'metadata' => [
                'registered_application_id' => $application->getKey(),
                'registered_application_key' => $application->key,
                'invite_code_id' => $code->getKey(),
                ...$metadata,
            ],
        ]);
    }
}
