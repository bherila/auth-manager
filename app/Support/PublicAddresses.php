<?php

namespace BWH\AuthManager\Support;

use Illuminate\Http\Client\PendingRequest;

/**
 * The addresses a host name resolves to, when every one of them is public. A server-side fetch
 * of an address an administrator or a web page supplied pins the connection to one of these, so
 * a name that resolves to a private, loopback, link-local or reserved address is never reached.
 */
class PublicAddresses
{
    /** @return list<string> Empty when the name does not resolve, or any address is not public. */
    public function resolve(string $host): array
    {
        $host = trim($host, '[]');
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            $addresses = [$host];
        } else {
            $addresses = [];
            foreach (@dns_get_record($host, DNS_A | DNS_AAAA) ?: [] as $record) {
                foreach (['ip', 'ipv6'] as $field) {
                    if (isset($record[$field]) && is_string($record[$field])) {
                        $addresses[] = $record[$field];
                    }
                }
            }
        }
        if ($addresses === []) {
            return [];
        }
        foreach ($addresses as $address) {
            if (! self::isPublic($address)) {
                return [];
            }
        }

        return array_values(array_unique($addresses));
    }

    /** Whether an IP address is one the public internet routes: not private, shared, loopback, link-local or reserved. */
    public static function isPublic(string $address): bool
    {
        return filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) !== false;
    }

    /**
     * The request, bound to the public addresses its host resolves to now and to a response of at
     * most `$limit` bytes, or null when the host has none. cURL connects to the addresses checked
     * here, so a second lookup can't answer differently. A proxy would resolve the host itself, so
     * none is used, whatever the environment sets.
     */
    public function pin(PendingRequest $request, string $url, int $limit): ?PendingRequest
    {
        $host = parse_url($url, PHP_URL_HOST);
        $addresses = is_string($host) ? $this->resolve($host) : [];
        if ($addresses === []) {
            return null;
        }
        $port = parse_url($url, PHP_URL_PORT) ?: (parse_url($url, PHP_URL_SCHEME) === 'http' ? 80 : 443);
        $bracketed = array_map(static fn (string $address): string => str_contains($address, ':') ? "[{$address}]" : $address, $addresses);

        return $request->withOptions([
            // A host that is an address itself has nothing to look up.
            'curl' => $addresses === [trim($host, '[]')] ? [] : [CURLOPT_RESOLVE => [$host.':'.$port.':'.implode(',', $bracketed)]],
            'proxy' => ['no' => ['*']],
            // Guzzle serves streamed requests from its stream handler, which refuses cURL options.
            // The progress check bounds the body instead.
            'stream' => false,
            'progress' => static fn (int $expected, int $received): bool => $expected > $limit || $received > $limit,
        ]);
    }
}
