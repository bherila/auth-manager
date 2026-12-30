<?php

namespace BWH\AuthManager\Services\AccessLists;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use BWH\AuthManager\Services\Invitations\ApplicationInvitationRefused;
use BWH\AuthManager\Services\Invitations\RequestingClient;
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
 *
 * A personal link ("Personal links" there) is a code someone makes through the application to
 * invite one person: it spends their allowance as an email invitation does, and only they and the
 * administrators can revoke it.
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
    public function create(Request $request, User $actor, RegisteredApplication $application, #[SensitiveParameter] ?string $chosen, ?string $label, int $maxUses, ?CarbonInterface $expiresAt, ?int $owner, ?array $payload, ?RequestingClient $via = null): array
    {
        $plaintext = $chosen ?? ApplicationInviteCode::generate();
        $normalized = ApplicationInviteCode::normalize($plaintext);
        if (preg_match(ApplicationInviteCode::PATTERN, $normalized) !== 1) {
            throw ValidationException::withMessages(['code' => __('A code is 6 to 32 letters and digits; dashes and spaces are ignored.')]);
        }
        // An object with keys 0, 1, … would be stored and returned as a list, which clients refuse.
        // They read an empty one as an empty object.
        if ($payload !== null && $payload !== [] && array_is_list($payload)) {
            throw ValidationException::withMessages(['payload' => __('The payload must be an object with named members.')]);
        }
        if ($payload !== null && strlen((string) json_encode($payload)) > self::MAX_PAYLOAD_BYTES) {
            throw ValidationException::withMessages(['payload' => __('The payload is too large.')]);
        }

        try {
            $code = DB::transaction(function () use ($request, $actor, $application, $chosen, $normalized, $label, $maxUses, $expiresAt, $owner, $payload, $via): ApplicationInviteCode {
                $users = $this->administrators->lockDirectory();
                $this->administrators->actorOrApplicationPerson($users, $actor, $request, $via);
                if ($owner !== null) {
                    $person = $users->first(static fn (User $user): bool => (int) $user->getKey() === $owner);
                    abort_unless($person instanceof User && ! $person->trashed(), 404);
                }
                $code = new ApplicationInviteCode;
                $code->forceFill([
                    'registered_application_id' => $application->getKey(),
                    'code_hash' => ApplicationInviteCode::hashCode($normalized),
                    'hint' => substr($normalized, 0, 4),
                    'label' => $label,
                    'owner' => $owner,
                    'max_uses' => $maxUses,
                    'uses' => 0,
                    'expires_at' => $expiresAt,
                    'created_by' => $actor->getKey(),
                    'payload' => $payload,
                    'generated' => $chosen === null,
                ])->save();
                $this->record($request, $actor, self::EVENT_CREATED, $application, $code, ['max_uses' => $maxUses, 'owner' => $owner === null ? null : (string) $owner, ...$this->viaMetadata($via)]);

                return $code;
            }, 3);
        } catch (UniqueConstraintViolationException) {
            throw ValidationException::withMessages(['code' => __('That code is taken. Choose another.')]);
        }

        return ['code' => $code, 'plaintext' => $plaintext];
    }

    public function revoke(Request $request, User $actor, RegisteredApplication $application, ApplicationInviteCode $code, ?RequestingClient $via = null): ApplicationInviteCode
    {
        return DB::transaction(function () use ($request, $actor, $application, $code, $via): ApplicationInviteCode {
            $users = $this->administrators->lockDirectory();
            $this->administrators->actorOrApplicationPerson($users, $actor, $request, $via);
            $locked = ApplicationInviteCode::query()->lockForUpdate()->findOrFail($code->getKey());
            abort_unless($locked->registered_application_id === (int) $application->getKey(), 404);

            return $this->end($request, $actor, $application, $locked, $via);
        }, 3);
    }

    /**
     * Make a link that admits one person, whoever opens it, with `$owner` as their inviter. It
     * needs what an email invitation needs, spends the same allowance and lasts as long.
     *
     * @param  array<string, mixed>|null  $payload
     * @return array{code: ApplicationInviteCode, plaintext: string}
     *
     * @throws ApplicationInvitationRefused
     */
    public function createLink(Request $request, User $owner, RegisteredApplication $application, ?array $payload, RequestingClient $via, int $places = 1, ?CarbonInterface $expiresAt = null, ?string $label = null): array
    {
        if ($payload !== null && strlen((string) json_encode($payload)) > self::MAX_PAYLOAD_BYTES) {
            throw new ApplicationInvitationRefused('invalid_request', 422, 'The payload is too large.');
        }
        $this->invitations->throttleLink($owner, $via);
        $plaintext = ApplicationInviteCode::generate();
        $normalized = ApplicationInviteCode::normalize($plaintext);

        $code = DB::transaction(function () use ($request, $owner, $application, $normalized, $payload, $via, $places, $expiresAt, $label): ApplicationInviteCode {
            try {
                $paid = $this->invites->spend($owner, $application, administrator: false, places: $places, requireRules: $label !== null);
            } catch (InviteRefused $refused) {
                throw new ApplicationInvitationRefused($refused->error, 403, $refused->getMessage());
            }
            $code = new ApplicationInviteCode;
            $code->forceFill([
                'registered_application_id' => $application->getKey(),
                'code_hash' => ApplicationInviteCode::hashCode($normalized),
                'hint' => substr($normalized, 0, 4),
                'owner' => $owner->getKey(),
                'created_by' => $owner->getKey(),
                'max_uses' => $places,
                'label' => $label,
                'uses' => 0,
                'expires_at' => $expiresAt ?? now()->addDays($this->invitations->expiresAfterDays($application)),
                'payload' => $payload,
                'personal' => true,
                'generated' => true,
                ...$paid,
            ])->save();
            $this->record($request, $owner, self::EVENT_CREATED, $application, $code, ['personal' => true, 'max_uses' => $places, ...$this->viaMetadata($via)]);

            return $code;
        }, 3);

        return ['code' => $code, 'plaintext' => $plaintext];
    }

    /**
     * Revoke one of the owner's own links; anyone else's is not found. An unused one gives back
     * what it spent, and one already used stays used.
     *
     * @throws ApplicationInvitationRefused
     */
    public function revokeLink(Request $request, User $owner, RegisteredApplication $application, int $id, RequestingClient $via): ApplicationInviteCode
    {
        return DB::transaction(function () use ($request, $owner, $application, $id, $via): ApplicationInviteCode {
            $link = ApplicationInviteCode::query()->lockForUpdate()->whereKey($id)->personalTo($owner, $application)->first();
            if (! $link instanceof ApplicationInviteCode) {
                throw new ApplicationInvitationRefused('code_not_found', 404, 'No such link.');
            }

            return $link->uses > 0 ? $link : $this->end($request, $owner, $application, $link, $via);
        }, 3);
    }

    /**
     * Give back what links that expired unused spent, for applications set to return them.
     *
     * @return int how many were given back
     */
    public function returnExpiredLinks(): int
    {
        $returned = 0;
        $applications = RegisteredApplication::query()->where('return_expired_invites', true)
            ->orWhereIn('id', ApplicationInviteCode::query()->reservedGroup()->whereNull('allowance_settled_at')
                ->where('expires_at', '<', now())->select('registered_application_id'));
        foreach ($applications->get() as $application) {
            ApplicationInviteCode::query()->where('registered_application_id', $application->getKey())
                ->when(! $application->return_expired_invites, fn ($query) => $query->reservedGroup())
                ->whereColumn('uses', '<', 'max_uses')->whereNull('revoked_at')->where('expires_at', '<', now())
                ->whereNotNull('allowance_subject')->whereNull('allowance_settled_at')
                ->select('id')->lazyById(500)
                ->each(function (ApplicationInviteCode $expired) use ($application, &$returned): void {
                    $returned += DB::transaction(function () use ($expired, $application): int {
                        // It may have been used just before it expired, since it was found.
                        $locked = ApplicationInviteCode::query()->lockForUpdate()->find($expired->getKey());

                        if (! $locked instanceof ApplicationInviteCode || $locked->revoked_at !== null || ! $locked->expires_at?->isPast()
                            || $locked->uses >= $locked->max_uses) {
                            return 0;
                        }

                        return $this->invites->settle($locked, $application) ? $locked->max_uses - $locked->uses : 0;
                    });
                });
        }

        return $returned;
    }

    /** Revoke a code locked for update, once, giving back what an unused one spent. */
    private function end(Request $request, User $actor, RegisteredApplication $application, ApplicationInviteCode $code, ?RequestingClient $via): ApplicationInviteCode
    {
        if ($code->revoked_at === null) {
            $code->forceFill(['revoked_at' => now(), 'revoked_by' => $actor->getKey()])->save();
            if ($code->uses < $code->max_uses) {
                $this->invites->settle($code, $application);
            }
            $this->record($request, $actor, self::EVENT_REVOKED, $application, $code, ['uses' => $code->uses, ...$this->viaMetadata($via)]);
        }

        return $code;
    }

    /**
     * The code with this text when it can be shared as a link, whether or not it still works: a
     * personal link, or one the provider generated. A chosen code can be guessed, so it is never
     * found here, and nor is one from before that was recorded.
     */
    public function link(#[SensitiveParameter] string $plaintext): ?ApplicationInviteCode
    {
        $normalized = ApplicationInviteCode::normalize($plaintext);

        return preg_match(ApplicationInviteCode::PATTERN, $normalized) !== 1 ? null
            : ApplicationInviteCode::query()->where('code_hash', ApplicationInviteCode::hashCode($normalized))
                ->where(static fn ($shareable) => $shareable->where('personal', true)->orWhere('generated', true))->first();
    }

    /**
     * The usable code with this text, with its application, or why there is none: one answer for a
     * code that does not exist and one that cannot be used, so redeeming reveals no more. A code
     * `$redeemer` has already redeemed is found even when it can no longer be used, so redeeming it
     * again answers the same. `$only` limits it to one application's codes.
     *
     * @return array{0: ?ApplicationInviteCode, 1: ?RegisteredApplication}
     */
    public function find(#[SensitiveParameter] string $plaintext, bool $lock = false, ?User $redeemer = null, ?RegisteredApplication $only = null): array
    {
        $normalized = ApplicationInviteCode::normalize($plaintext);
        if (preg_match(ApplicationInviteCode::PATTERN, $normalized) !== 1) {
            return [null, null];
        }
        $code = ApplicationInviteCode::query()->where('code_hash', ApplicationInviteCode::hashCode($normalized))
            ->when($lock, fn ($query) => $query->lockForUpdate())->first();
        $application = $code === null ? null : RegisteredApplication::query()->whereKey($code->registered_application_id)->where('enabled', true)->first();
        if (! $code instanceof ApplicationInviteCode || ! $application instanceof RegisteredApplication
            || ($only !== null && (int) $only->getKey() !== (int) $application->getKey())) {
            return [null, null];
        }
        if ($redeemer !== null && $code->redeemedBy($redeemer)) {
            return [$code, $application];
        }
        if ($code->unavailable() !== null || ! $this->invites->ownerPermits($code, $application)) {
            return [null, null];
        }

        return [$code, $application];
    }

    /**
     * Someone signed in redeems a code: the use is spent and they are allowed now. A code with a
     * payload is also an entitlement, so a member redeeming it is recorded and spends a use too; a
     * code without one spends nothing for someone the list already allows. Redeeming a code again
     * spends nothing and answers the same. One an administrator denied stays denied.
     *
     * `$only` and `$via` are set when an application redeems on the person's behalf: only its own
     * codes count, and the audit names its client.
     *
     * @return array{application: RegisteredApplication, code: ApplicationInviteCode, admitted: bool, redeemed: bool}
     *
     * @throws ValidationException
     */
    public function redeem(Request $request, User $person, #[SensitiveParameter] string $plaintext, ?RegisteredApplication $only = null, ?RequestingClient $via = null): array
    {
        // A refusal is decided inside the transaction and recorded after it, so it is not rolled back.
        $result = DB::transaction(function () use ($request, $person, $plaintext, $only, $via): ?array {
            [$code, $application] = $this->find($plaintext, lock: true, redeemer: $person, only: $only);
            if ($code === null || $application === null) {
                return null;
            }
            $allowed = $this->lists->allows($person, $application);
            // Opening one's own link, say to check it, does not use it up.
            $own = $code->personal && $code->owner === (int) $person->getKey();
            if ($code->redeemedBy($person) || ($allowed && ($own || ! $code->entitles()))) {
                return ['application' => $application, 'code' => $code, 'admitted' => false, 'redeemed' => false];
            }
            if (! $allowed) {
                $denied = $this->lists->matching($person, $application)->contains('effect', ApplicationAccessEntry::EFFECT_DENY);
                if ($denied || $person->isTestLogin()) {
                    return null;
                }
            }
            $code->recordRedemption($person);
            if (! $allowed) {
                foreach ($this->lists->clientIds($application) as $clientId) {
                    $this->grants->grant((string) $person->getKey(), $clientId, ApplicationAccessEntry::SOURCE_CODE, $code->owner, (string) $code->getKey());
                }
            }
            $this->record($request, $person, self::EVENT_REDEEMED, $application, $code, ['signed_in' => true, 'admitted' => ! $allowed, ...$this->viaMetadata($via)], $person);

            return ['application' => $application, 'code' => $code, 'admitted' => ! $allowed, 'redeemed' => true];
        }, 3);

        return $result ?? $this->reject($request, $person, $via);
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
            throw ValidationException::withMessages(['code' => __('Email is not available right now, so this code cannot be used. Try again later.')]);
        }
        $this->invitations->createFromCode($request, $code, $application, $email);

        return $application;
    }

    /** @return array<string, string> */
    private function viaMetadata(?RequestingClient $via): array
    {
        return $via === null ? [] : ['via' => 'application', 'oauth_client_id' => $via->clientId];
    }

    /** @throws ValidationException */
    private function reject(Request $request, ?User $person, ?RequestingClient $via = null): never
    {
        AuthAuditLog::create([
            'user_id' => $person?->getKey(),
            'event' => self::EVENT_REJECTED,
            'auth_method' => 'invite_code',
            'succeeded' => false,
            'ip_address' => ClientIp::resolve($request),
            'user_agent' => $request->userAgent(),
            'metadata' => $this->viaMetadata($via),
        ]);

        throw ValidationException::withMessages(['code' => __('That code is not valid. Check it and try again.')]);
    }

    /** @param array<string, mixed> $metadata */
    private function record(Request $request, User $actor, string $event, RegisteredApplication $application, ApplicationInviteCode $code, array $metadata, ?User $person = null): void
    {
        AuthAuditLog::create([
            'user_id' => $person?->getKey(),
            'acting_user_id' => $actor->getKey(),
            'event' => $event,
            'auth_method' => $person === null && ! $code->personal ? 'admin' : 'invite_code',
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
