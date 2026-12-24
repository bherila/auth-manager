<?php

namespace BWH\AuthManager\Services\Federation;

use BWH\Auth\OAuth\Client\OAuthHttpTransport;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;

final class FederationTransport implements OAuthHttpTransport
{
    /** @param string $issuer the provider these requests are for; its endpoints may be on other hosts */
    public function __construct(private readonly FederationLimits $limits, private readonly string $issuer) {}

    /**
     * Keep a temporary outage distinct from a definitive denial, including at the identity endpoint.
     * A host that has only private addresses, or none, is never contacted: failing to resolve looks
     * the same as an outage, so it is reported as one and the log says which setting permits it.
     */
    public function prepare(PendingRequest $request, string $url): PendingRequest
    {
        $request = $this->limits->outbound($request, $url, $this->issuer);
        if ($request === null) {
            Log::warning('An identity provider does not resolve to a public address, so it was not contacted. If it is on a private network, list its issuer in AUTH_MANAGER_FEDERATION_ISSUERS.', ['issuer' => $this->issuer]);

            throw new ServiceUnavailableHttpException(60, __('The identity provider is temporarily unavailable.'));
        }

        return $request->withoutRedirecting()->afterResponse(static function (Response $response): void {
            if ($response->serverError() || $response->status() === 429) {
                throw new ServiceUnavailableHttpException(60, __('The identity provider is temporarily unavailable.'));
            }
        });
    }
}
