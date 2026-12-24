<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\Auth\OAuth\Client\OAuthHttpTransport;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;

final class FederationTransport implements OAuthHttpTransport
{
    /** Keep a temporary outage distinct from a definitive denial, including at the identity endpoint. */
    public function prepare(PendingRequest $request, string $url): PendingRequest
    {
        return $request->withoutRedirecting()->afterResponse(static function (Response $response): void {
            if ($response->serverError() || $response->status() === 429) {
                throw new ServiceUnavailableHttpException(60, __('The identity provider is temporarily unavailable.'));
            }
        });
    }
}
