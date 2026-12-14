<?php

namespace BWH\AuthManager\Support;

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
            if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
                return [];
            }
        }

        return array_values(array_unique($addresses));
    }
}
