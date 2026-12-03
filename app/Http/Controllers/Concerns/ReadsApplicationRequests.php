<?php

namespace BWH\AuthManager\Http\Controllers\Concerns;

use BWH\AuthManager\Http\Middleware\AuthenticateApplicationInvitationRequest;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Invitations\ApplicationInvitationRefused;
use BWH\AuthManager\Services\Invitations\RequestingClient;
use Illuminate\Http\Request;
use JsonException;

/**
 * What {@see AuthenticateApplicationInvitationRequest} established about a call from an
 * application's client: the actor, the application and the client, and the body its actor
 * assertion covers.
 */
trait ReadsApplicationRequests
{
    /**
     * The JSON object the assertion's body hash covers, with no members but these.
     *
     * @param  list<string>  $allowed
     * @return array<string, mixed>
     *
     * @throws ApplicationInvitationRefused
     */
    private function body(Request $request, array $allowed): array
    {
        try {
            $decoded = json_decode($request->getContent(), false, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            $decoded = null;
        }
        if (! $decoded instanceof \stdClass) {
            throw new ApplicationInvitationRefused('invalid_request', 422, 'The body must be a JSON object.');
        }
        $body = json_decode((string) json_encode($decoded), true);
        $body = is_array($body) ? $body : [];
        $unknown = array_values(array_diff(array_keys($body), $allowed));
        if ($unknown !== []) {
            throw new ApplicationInvitationRefused('invalid_request', 422, 'The request is not valid.',
                ['errors' => array_fill_keys($unknown, ['This field is not accepted.'])]);
        }

        return $body;
    }

    private function actor(Request $request): User
    {
        return $request->attributes->get(AuthenticateApplicationInvitationRequest::ACTOR);
    }

    private function application(Request $request): RegisteredApplication
    {
        return $request->attributes->get(AuthenticateApplicationInvitationRequest::APPLICATION);
    }

    private function via(Request $request): RequestingClient
    {
        /** @var PassportClient $client */
        $client = $request->attributes->get(AuthenticateApplicationInvitationRequest::CLIENT);

        return new RequestingClient((string) $client->getKey());
    }
}
