<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Controllers\Concerns\ReadsApplicationRequests;
use BWH\AuthManager\Http\Middleware\AuthenticateApplicationInvitationRequest;
use BWH\AuthManager\Models\ApplicationInviteAllowance;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\AccessListAdministration;
use BWH\AuthManager\Services\AccessLists\InviteAuthority;
use BWH\AuthManager\Services\AccessLists\InviteCodes;
use BWH\AuthManager\Services\Invitations\ApplicationInvitationRefused;
use BWH\AuthManager\Support\ApplicationInvitations;
use Carbon\CarbonImmutable;
use Carbon\CarbonInterface;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\ValidationException;

/**
 * An application manages its own invite codes and invite allowances, and redeems codes for the
 * person signed in to it (docs/application-invitations.md, "Codes and allowances").
 *
 * The caller is authenticated by {@see AuthenticateApplicationInvitationRequest}: a client
 * credentials token, a signed actor assertion, and an actor who may sign in to the application.
 * Redeeming needs only that, since the actor redeems for themselves. Everything else also needs the
 * application listed in `AUTH_MANAGER_APPLICATION_ADMINISTRATION`: the application decides who
 * among its people may do it before calling, as it does for invitations. Codes and allowances are
 * the application's own; another application's are never found.
 */
final class ApplicationInviteAdministrationController extends Controller
{
    use ReadsApplicationRequests;

    private const MAX_LIST = 500;

    public function __construct(
        private readonly InviteCodes $codes,
        private readonly AccessListAdministration $administration,
        private readonly InviteAuthority $invites,
        private readonly ApplicationInvitations $applications,
    ) {}

    /** Create a code. Its text is returned only in this answer. */
    public function storeCode(Request $request): JsonResponse
    {
        $body = $this->body($request, ['code', 'label', 'max_uses', 'expires_at', 'payload', 'reserve_invites']);
        $this->requireAdministration($request);
        if ($this->reserved($body)) {
            $input = $this->validated($body, [
                'code' => ['missing'],
                'payload' => ['missing'],
                'label' => ['required', 'string', 'max:120'],
                'max_uses' => ['required', 'integer', 'min:1', 'max:500'],
                'expires_at' => ['required', 'date', 'after:now', 'before_or_equal:+90 days'],
            ]);
            $created = $this->refusing(fn (): array => $this->codes->createLink($request, $this->actor($request), $this->application($request),
                null, $this->via($request), (int) $input['max_uses'], CarbonImmutable::parse($input['expires_at']), $input['label']));

            return $this->json(['code' => $this->code($created['code']), 'plaintext' => $created['plaintext']], 201);
        }

        $input = $this->validated($body, [
            'code' => ['nullable', 'string', 'max:64'],
            'label' => ['nullable', 'string', 'max:120'],
            'max_uses' => ['required', 'integer', 'min:1', 'max:'.InviteCodes::MAX_USES],
            'expires_at' => ['nullable', 'date', 'after:now', 'before:+5 years'],
            'payload' => ['nullable', 'array', 'max:32'],
        ]);

        $created = $this->refusing(fn (): array => $this->codes->create($request, $this->actor($request), $this->application($request),
            isset($input['code']) && $input['code'] !== '' ? (string) $input['code'] : null,
            $input['label'] ?? null,
            (int) $input['max_uses'],
            isset($input['expires_at']) ? CarbonImmutable::parse($input['expires_at']) : null,
            null,
            $input['payload'] ?? null,
            $this->via($request),
        ));

        return $this->json(['code' => $this->code($created['code']), 'plaintext' => $created['plaintext']], 201);
    }

    /** @param array<string, mixed> $body */
    private function reserved(array $body): bool
    {
        if (! array_key_exists('reserve_invites', $body)) {
            return false;
        }
        if ($body['reserve_invites'] !== true) {
            throw new ApplicationInvitationRefused('invalid_request', 422, 'Invalid reservation option.');
        }

        return true;
    }

    /** The application's codes, newest first, without their text. */
    public function codes(Request $request): JsonResponse
    {
        $body = $this->body($request, ['reserve_invites']);
        $this->requireAdministration($request);
        $codes = ApplicationInviteCode::query()
            ->where('registered_application_id', $this->application($request)->getKey())
            ->when($this->reserved($body), fn ($query) => $query->reservedGroup())
            ->orderBy('personal') // Personal links after the application's own codes.
            ->orderByDesc('id')
            ->limit(self::MAX_LIST)
            ->get();

        return $this->json(['codes' => $codes->map(fn (ApplicationInviteCode $code): array => $this->code($code))->values()]);
    }

    public function revokeCode(Request $request, string $code): JsonResponse
    {
        $this->body($request, []);
        $this->requireAdministration($request);
        $found = ApplicationInviteCode::query()
            ->whereKey((int) $code)
            ->where('registered_application_id', $this->application($request)->getKey())
            ->first();
        if (! $found instanceof ApplicationInviteCode) {
            throw new ApplicationInvitationRefused('code_not_found', 404, 'No such code for this application.');
        }
        $revoked = $this->codes->revoke($request, $this->actor($request), $this->application($request), $found, $this->via($request));

        return $this->json(['code' => $this->code($revoked)]);
    }

    /**
     * The actor redeems a code of this application. `redeemed` is false when it gave them nothing
     * new: they had redeemed it before, or it only admits and they were already admitted.
     */
    public function redeem(Request $request): JsonResponse
    {
        $body = $this->body($request, ['code']);
        $input = $this->validated($body, ['code' => ['required', 'string', 'max:64']]);
        $actor = $this->actor($request);
        $key = 'application-code-redeem:'.$actor->getKey();
        $limit = (int) config('application-invitations.redeem_per_actor_per_minute', 10);
        if (RateLimiter::tooManyAttempts($key, $limit)) {
            throw new ApplicationInvitationRefused('rate_limited', 429, 'Too many codes. Try again later.', [],
                ['Retry-After' => (string) RateLimiter::availableIn($key)]);
        }
        RateLimiter::hit($key, 60);

        try {
            $result = $this->codes->redeem($request, $actor, (string) $input['code'], $this->application($request), $this->via($request));
        } catch (ValidationException) {
            throw new ApplicationInvitationRefused('invalid_code', 422, 'That code is not valid.');
        }

        return $this->json(['redemption' => [
            'code_id' => $result['code']->id,
            'admitted' => $result['admitted'],
            'redeemed' => $result['redeemed'],
            'payload' => $result['code']->payload,
        ]]);
    }

    /** Who has an allowance, and the application's invite rules and default. */
    public function allowances(Request $request): JsonResponse
    {
        $this->body($request, []);
        $this->requireAdministration($request);
        $application = $this->application($request);
        $allowances = ApplicationInviteAllowance::query()
            ->where('registered_application_id', $application->getKey())
            ->orderBy('id')
            ->limit(self::MAX_LIST)
            ->get();
        $subjects = User::query()->whereKey($allowances->pluck('subject')->all())->get()
            ->mapWithKeys(static fn (User $user): array => [(int) $user->getKey() => $user->providerSubject()]);

        return $this->json([
            'in_force' => $this->invites->inForce($application),
            'default_allowance' => $application->default_invite_allowance,
            'allowances' => $allowances
                ->filter(static fn (ApplicationInviteAllowance $allowance): bool => isset($subjects[$allowance->subject]))
                ->map(fn (ApplicationInviteAllowance $allowance): array => $this->allowance($allowance, $subjects[$allowance->subject]))
                ->values(),
        ]);
    }

    /**
     * Set one person's allowance, or with `add`, add to what they have left. `expires_at` applies
     * to the whole balance.
     */
    public function setAllowance(Request $request): JsonResponse
    {
        $body = $this->body($request, ['subject', 'remaining', 'expires_at', 'add']);
        $this->requireAdministration($request);
        $input = $this->validated($body, [
            'subject' => ['required', 'string', 'max:255'],
            'remaining' => ['required', 'integer', 'min:0', 'max:'.AccessListAdministration::MAX_ALLOWANCE],
            'expires_at' => ['nullable', 'date', 'after:now', 'before:+5 years'],
            'add' => ['sometimes', 'boolean'],
        ]);
        $person = $this->person((string) $input['subject']);
        $allowance = $this->refusing(fn (): ApplicationInviteAllowance => $this->administration->setAllowance(
            $request, $this->actor($request), $this->application($request), (int) $person->getKey(), (int) $input['remaining'],
            isset($input['expires_at']) ? CarbonImmutable::parse($input['expires_at']) : null,
            $this->via($request), (bool) ($input['add'] ?? false),
        ));

        return $this->json(['allowance' => $this->allowance($allowance, $person->providerSubject())]);
    }

    public function removeAllowance(Request $request): JsonResponse
    {
        $body = $this->body($request, ['subject']);
        $this->requireAdministration($request);
        $input = $this->validated($body, ['subject' => ['required', 'string', 'max:255']]);
        $person = $this->person((string) $input['subject']);
        $application = $this->application($request);
        $exists = ApplicationInviteAllowance::query()
            ->where('registered_application_id', $application->getKey())
            ->where('subject', $person->getKey())
            ->exists();
        if ($exists) {
            $this->administration->removeAllowance($request, $this->actor($request), $application, (int) $person->getKey(), $this->via($request));
        }

        return $this->json(['removed' => $exists]);
    }

    /** @throws ApplicationInvitationRefused */
    private function requireAdministration(Request $request): void
    {
        if (! $this->applications->administers($this->application($request)->key)) {
            throw new ApplicationInvitationRefused('administration_not_enabled', 403, 'This application may not manage its invite codes or allowances here.');
        }
    }

    /**
     * @param  array<string, mixed>  $body
     * @param  array<string, mixed>  $rules
     * @return array<string, mixed>
     *
     * @throws ApplicationInvitationRefused
     */
    private function validated(array $body, array $rules): array
    {
        $validator = Validator::make($body, $rules);
        if ($validator->fails()) {
            throw new ApplicationInvitationRefused('invalid_request', 422, 'The request is not valid.', ['errors' => $validator->errors()->toArray()]);
        }

        return $validator->validated();
    }

    /**
     * A person by provider subject: any other answer is the same refusal, so nothing is learned
     * about who has an account here.
     *
     * @throws ApplicationInvitationRefused
     */
    private function person(string $subject): User
    {
        $person = User::query()->where('subject', $subject)
            ->orWhere(fn ($where) => $where->whereNull('subject')->whereKey(ctype_digit($subject) ? (int) $subject : 0))
            ->first();
        if (! $person instanceof User) {
            throw new ApplicationInvitationRefused('subject_not_found', 404, 'No such person.');
        }

        return $person;
    }

    /**
     * Run a change, turning the service's validation refusals into this API's answers.
     *
     * @template T
     *
     * @param  callable(): T  $change
     * @return T
     *
     * @throws ApplicationInvitationRefused
     */
    private function refusing(callable $change): mixed
    {
        try {
            return $change();
        } catch (ValidationException $refused) {
            $errors = $refused->errors();
            $error = match (true) {
                isset($errors['application']) => 'access_list_inactive',
                isset($errors['code']) => 'invalid_code',
                default => 'invalid_request',
            };

            throw new ApplicationInvitationRefused($error, $error === 'access_list_inactive' ? 409 : 422, (string) collect($errors)->flatten()->first(), ['errors' => $errors]);
        }
    }

    /** @return array<string, mixed> */
    private function code(ApplicationInviteCode $code): array
    {
        return [
            'id' => $code->id,
            'hint' => $code->hint,
            'label' => $code->label,
            'max_uses' => $code->max_uses,
            'uses' => $code->uses,
            'expires_at' => $this->time($code->expires_at),
            'revoked_at' => $this->time($code->revoked_at),
            'status' => $code->unavailable() ?? 'active',
            'payload' => $code->payload,
            'created_at' => $this->time($code->created_at),
        ];
    }

    /** @return array{subject: string, remaining: int, expires_at: ?string, expired: bool} */
    private function allowance(ApplicationInviteAllowance $allowance, string $subject): array
    {
        return [
            'subject' => $subject,
            'remaining' => $allowance->remaining,
            'expires_at' => $this->time($allowance->expires_at),
            'expired' => $allowance->expired(),
        ];
    }

    private function time(?CarbonInterface $time): ?string
    {
        return $time === null ? null : CarbonImmutable::parse($time)->utc()->format('Y-m-d\TH:i:s\Z');
    }

    /** @param array<string, mixed> $body */
    private function json(array $body, int $status = 200): JsonResponse
    {
        return response()->json($body, $status, ['Cache-Control' => 'no-store']);
    }
}
