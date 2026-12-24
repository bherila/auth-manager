<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Controllers\Concerns\ReadsApplicationRequests;
use BWH\AuthManager\Http\Middleware\AuthenticateApplicationInvitationRequest;
use BWH\AuthManager\Models\ApplicationInviteCode;
use BWH\AuthManager\Services\AccessLists\InviteCodes;
use BWH\AuthManager\Services\Invitations\ApplicationInvitationRefused;
use Carbon\CarbonInterface;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * Links the actor makes to invite one person each (docs/application-invitations.md, "Personal
 * links"). The caller is authenticated by {@see AuthenticateApplicationInvitationRequest}, and the
 * actor sees and revokes only their own.
 */
final class ApplicationInviteLinkController extends Controller
{
    use ReadsApplicationRequests;

    private const MAX_LIST = 500;

    public function __construct(private readonly InviteCodes $codes) {}

    /** Make a link. Its address is returned only in this answer. */
    public function store(Request $request): JsonResponse
    {
        $payload = $this->body($request, ['payload'])['payload'] ?? null;
        // An object with keys 0, 1, … would be stored and returned as a list, which clients refuse.
        if ($payload !== null && (! is_array($payload) || array_is_list($payload) || count($payload) > 32)) {
            throw new ApplicationInvitationRefused('invalid_request', 422, 'The request is not valid.', ['errors' => ['payload' => ['The payload must be an object with at most 32 members.']]]);
        }
        $created = $this->codes->createLink($request, $this->actor($request), $this->application($request), $payload, $this->via($request));

        return response()->json([
            'link' => $this->link($created['code']),
            'code' => $created['plaintext'],
            'url' => route('auth-manager.invite-codes.show', ['code' => $created['plaintext']]),
        ], 201);
    }

    /** The actor's own links, newest first, without their addresses. */
    public function index(Request $request): JsonResponse
    {
        $this->body($request, []);
        $links = ApplicationInviteCode::query()
            ->personalTo($this->actor($request), $this->application($request))
            ->orderByDesc('id')->limit(self::MAX_LIST)->get();

        return response()->json(['links' => $links->map(fn (ApplicationInviteCode $link): array => $this->link($link))->values()]);
    }

    /** Revoke one of the actor's own links; any other id gets one answer. */
    public function revoke(Request $request, string $link): JsonResponse
    {
        $this->body($request, []);

        return response()->json(['link' => $this->link(
            $this->codes->revokeLink($request, $this->actor($request), $this->application($request), (int) $link, $this->via($request)),
        )]);
    }

    /** @return array<string, mixed> */
    private function link(ApplicationInviteCode $link): array
    {
        return [
            'id' => $link->id,
            // Used stays used, whatever happened to the link afterwards.
            'status' => $link->uses > 0 ? 'used' : ($link->unavailable() ?? 'active'),
            'expires_at' => self::time($link->expires_at),
            'created_at' => self::time($link->created_at),
            'payload' => $link->payload,
        ];
    }

    private static function time(?CarbonInterface $time): ?string
    {
        return $time?->toImmutable()->utc()->format('Y-m-d\TH:i:s\Z');
    }
}
