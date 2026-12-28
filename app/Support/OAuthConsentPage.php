<?php

namespace BWH\AuthManager\Support;

use BWH\Auth\OAuth\Server\OAuthConsentPresenter;
use Illuminate\Http\Request;
use Laravel\Passport\Scope;
use Uri\WhatWg\Url;

/**
 * What the provider's own consent page tells the person before they continue: what was asked
 * for, where the browser goes next, and whether anyone vouches for the application's name.
 */
final class OAuthConsentPage
{
    public const IDENTITY_SCOPE = 'identity:read';

    public function __construct(private readonly OAuthConsentPresenter $presenter) {}

    /**
     * @param  list<Scope>  $scopes  as Passport hands them to the view, described in the reader's language
     * @return array{permissions: list<string>, identityOnly: bool, returnsTo: ?string, selfRegistered: bool}
     */
    public function describe(Request $request, ?object $client, array $scopes): array
    {
        $ids = array_map(static fn (Scope $scope): string => (string) $scope->id, $scopes);

        return [
            'permissions' => array_values(array_map(static fn (Scope $scope): string => (string) $scope->description, $scopes)),
            // The short sentence is true only when identity is all that was asked for.
            'identityOnly' => $ids === [] || $ids === [self::IDENTITY_SCOPE],
            'returnsTo' => $client === null ? null : $this->returnsTo($this->presenter->redirectUri($request, $client)),
            // Nobody chose or checked the name of a client that registered itself.
            'selfRegistered' => $client !== null && $this->presenter->isDynamicClient($client),
        ];
    }

    /**
     * The host a browser is sent to for this redirect URI, read as a browser reads it. A URI that
     * is not a web address (an installed application's own scheme) is shown whole.
     */
    private function returnsTo(?string $uri): ?string
    {
        if ($uri === null || $uri === '') {
            return null;
        }

        try {
            $url = new Url($uri);
        } catch (\Throwable) {
            return $uri;
        }
        $host = (string) $url->getUnicodeHost();
        if ($host === '' || ! in_array($url->getScheme(), ['https', 'http'], true)) {
            return $uri;
        }
        $port = $url->getPort();

        return ($url->getScheme() === 'http' ? 'http://' : '').$host.($port === null ? '' : ':'.$port);
    }
}
