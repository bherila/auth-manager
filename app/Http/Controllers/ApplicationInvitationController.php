<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Controllers\Concerns\ReadsApplicationRequests;
use BWH\AuthManager\Http\Middleware\AuthenticateApplicationInvitationRequest;
use BWH\AuthManager\Models\AccessInvitation;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\InviteAuthority;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use BWH\AuthManager\Services\Invitations\ApplicationInvitationRefused;
use BWH\AuthManager\Services\Invitations\IssuedInvitation;
use Carbon\CarbonImmutable;
use Carbon\CarbonInterface;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;

/**
 * Admission invitations an application requests for itself: create, read, resend and revoke.
 *
 * The caller is authenticated by {@see AuthenticateApplicationInvitationRequest}. Everything here
 * acts only on the calling client's own invitations, and the answer to a create is the same whether
 * or not the address has an account here: nothing is looked up. The link is returned every time.
 * The contract is docs/application-invitations.md.
 */
class ApplicationInvitationController extends Controller
{
    use ReadsApplicationRequests;

    public function __construct(
        private readonly AccessInvitationService $invitations,
        private readonly InviteAuthority $invites,
    ) {}

    /**
     * Whether the actor may invite now, and how many invitations they have left: `in_force` false
     * means the application's access list sets no invite rules, and `allowance` null means no limit.
     */
    public function authority(Request $request): JsonResponse
    {
        $this->body($request, []);
        $authority = $this->invites->explain($this->actor($request), $this->application($request));

        return response()->json(['authority' => [
            'in_force' => $authority['in_force'],
            'allowed' => $authority['allowed'],
            'error' => $authority['error'],
            'allowance' => $authority['allowance'] === null ? null : [
                'remaining' => $authority['allowance']['remaining'],
                'expires_at' => $authority['allowance']['expires_at'] === null ? null
                    : CarbonImmutable::parse($authority['allowance']['expires_at'])->utc()->format('Y-m-d\TH:i:s\Z'),
            ],
        ]]);
    }

    public function store(Request $request): JsonResponse
    {
        $body = $this->body($request, ['email']);
        $validator = Validator::make($body, ['email' => ['required', 'string', 'email', 'max:255']]);
        if ($validator->fails()) {
            throw new ApplicationInvitationRefused('invalid_request', 422, 'The request is not valid.', ['errors' => $validator->errors()->toArray()]);
        }
        $this->requireMail();

        $issued = $this->invitations->create($request, $this->actor($request), $this->application($request), (string) $body['email'],
            ['application_admin' => false, 'workspaces' => []], $this->via($request));

        return $this->issued($issued, 201);
    }

    public function resend(Request $request, string $invitation): JsonResponse
    {
        $this->body($request, []);
        $found = $this->find($request, $invitation);
        $this->requireMail();

        return $this->issued($this->invitations->resend($request, $this->actor($request), $found, $this->application($request), $this->via($request)), 200);
    }

    /**
     * One of the calling client's own invitations as it stands now, with who accepted it and what
     * the mail provider last said about its newest email. Changes nothing.
     */
    public function show(Request $request, string $invitation): JsonResponse
    {
        $this->body($request, []);
        $found = $this->find($request, $invitation);
        $found->loadMissing('latestMail');

        return response()->json(['invitation' => [
            'id' => $found->getKey(),
            'status' => $found->status(),
            'expires_at' => self::time($found->expires_at),
            'accepted_by' => self::acceptedBy($found),
            'delivery' => self::delivery($found->latestMail),
        ]]);
    }

    public function revoke(Request $request, string $invitation): JsonResponse
    {
        $this->body($request, []);
        $revoked = $this->invitations->revoke($request, $this->actor($request), $this->find($request, $invitation), $this->via($request));

        return response()->json(['invitation' => ['id' => $revoked->getKey(), 'status' => $revoked->status()]]);
    }

    /**
     * One of the calling client's own invitations; any other id, another application's or another
     * client's included, gets the same answer.
     *
     * @throws ApplicationInvitationRefused
     */
    private function find(Request $request, string $id): AccessInvitation
    {
        $invitation = AccessInvitation::query()
            ->whereKey((int) $id)
            ->where('application', $this->application($request)->key)
            ->where('requesting_client_id', $this->via($request)->clientId)
            ->first();
        if (! $invitation instanceof AccessInvitation) {
            throw new ApplicationInvitationRefused('invitation_not_found', 404, 'No such invitation for this client.');
        }

        return $invitation;
    }

    /** @throws ApplicationInvitationRefused */
    private function requireMail(): void
    {
        if (! AccessInvitationService::mailDelivers()) {
            throw new ApplicationInvitationRefused('mail_unavailable', 503, 'Email is not configured to deliver on this provider, so invitations cannot be sent.');
        }
    }

    /**
     * The newest email's delivery state (docs/mail-delivery.md), or null when none was recorded.
     * Never the recipient hash, the message's own ids, or the mail service's free-form bounce text:
     * that text can name the recipient's mailbox or domain in forms the sanitizer cannot recognise,
     * and the bounce type is what an application acts on. The reason stays on the provider's own
     * access page.
     *
     * @return array{state: string, bounce_type: string|null, at: string}|null
     */
    private static function delivery(?OutboundMailMessage $mail): ?array
    {
        if (! $mail instanceof OutboundMailMessage) {
            return null;
        }
        $bounced = $mail->bounced();

        return [
            'state' => $mail->state,
            'bounce_type' => $bounced ? $mail->bounce_type : null,
            'at' => self::time($mail->state_changed_at),
        ];
    }

    /**
     * The provider subject of the account that accepted, the `sub` the application sees when that
     * person signs in; null while nobody has, or once the account is deleted.
     */
    private static function acceptedBy(AccessInvitation $invitation): ?string
    {
        return $invitation->status() === AccessInvitation::STATUS_ACCEPTED && $invitation->accepted_user_id !== null
            ? User::query()->find($invitation->accepted_user_id)?->providerSubject()
            : null;
    }

    private static function time(CarbonInterface $time): string
    {
        return $time->copy()->utc()->format('Y-m-d\TH:i:s\Z');
    }

    private function issued(IssuedInvitation $issued, int $status): JsonResponse
    {
        $invitation = $issued->invitation;

        return response()->json(['invitation' => [
            'id' => $invitation->getKey(),
            'status' => $invitation->status(),
            'expires_at' => self::time($invitation->expires_at),
            'link' => $issued->link,
            'email_sent' => $issued->sent,
        ]], $status);
    }
}
