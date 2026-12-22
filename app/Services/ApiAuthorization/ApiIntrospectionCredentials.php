<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

use BWH\AuthManager\Models\RegisteredApplication;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use JsonException;

/**
 * One credential per API, kept in the instance environment and never in the catalog:
 * the catalog is published, and a credential answers only for its own API's tokens.
 */
final class ApiIntrospectionCredentials
{
    private const ID = '/\A[A-Za-z0-9_-]{8,128}\z/';

    /** @return array{clients: array<string, array{api: string, secret_sha256: string}>, errors: list<string>} */
    public static function load(mixed $json): array
    {
        if ($json === null || $json === '') {
            return ['clients' => [], 'errors' => []];
        }
        try {
            $entries = is_string($json) && strlen($json) <= 65536 ? json_decode($json, true, 4, JSON_THROW_ON_ERROR) : null;
        } catch (JsonException) {
            $entries = null;
        }
        if (! is_array($entries) || array_is_list($entries) || count($entries) > 256) {
            return ['clients' => [], 'errors' => ['Invalid API introspection credentials.']];
        }
        $clients = $errors = [];
        foreach ($entries as $id => $entry) {
            $api = $entry['api'] ?? null;
            $digest = $entry['secret_sha256'] ?? null;
            if (! is_string($id) || preg_match(self::ID, $id) !== 1 || ! is_array($entry)
                || array_diff(array_keys($entry), ['api', 'secret_sha256'])
                || ! is_string($api) || strlen($api) > RegisteredApplication::KEY_MAX_LENGTH
                || preg_match(RegisteredApplication::KEY_PATTERN, $api) !== 1
                || ! is_string($digest) || preg_match('/\A[0-9a-f]{64}\z/', $digest) !== 1) {
                $errors[] = 'Invalid API introspection credential entry.';

                continue;
            }
            $clients[$id] = ['api' => $api, 'secret_sha256' => $digest];
        }

        return ['clients' => $clients, 'errors' => $errors];
    }

    /** @return array{client_id: string, secret: string, entry: array<string, array{api: string, secret_sha256: string}>} */
    public static function generate(string $api): array
    {
        $id = 'api-introspection-'.Str::lower(Str::random(24));
        $secret = Str::random(64);

        return ['client_id' => $id, 'secret' => $secret,
            'entry' => [$id => ['api' => $api, 'secret_sha256' => hash('sha256', $secret)]]];
    }

    /**
     * The authenticated credential, null when it does not authenticate, or false when the
     * request uses more than one method or a malformed one.
     *
     * @return array{client_id: string, api: string}|false|null
     */
    public function authenticate(Request $request): array|false|null
    {
        $header = $request->headers->get('Authorization');
        $posted = $request->request->has('client_id') || $request->request->has('client_secret');
        if ($header !== null) {
            if ($posted || ! preg_match('/\A(?i:Basic) ([A-Za-z0-9+\/=]{1,1024})\z/', $header, $match)) {
                return false;
            }
            $pair = base64_decode($match[1], true);
            if (! is_string($pair) || ! str_contains($pair, ':')) {
                return false;
            }
            [$id, $secret] = array_map(urldecode(...), explode(':', $pair, 2));
        } else {
            $id = $request->request->get('client_id');
            $secret = $request->request->get('client_secret');
            if (! is_string($id) || ! is_string($secret)) {
                return false;
            }
        }
        if (strlen($secret) > 512) {
            return null;
        }
        $client = config('auth-manager.api_introspection.credentials.clients')[$id] ?? null;
        // Compare even for an unknown identifier, so its timing matches a wrong secret.
        $matches = hash_equals($client['secret_sha256'] ?? str_repeat('0', 64), hash('sha256', $secret));

        return $client && $matches ? ['client_id' => $id, 'api' => $client['api']] : null;
    }
}
