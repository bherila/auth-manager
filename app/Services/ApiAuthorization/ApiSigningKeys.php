<?php

namespace BWH\AuthManager\Services\ApiAuthorization;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Illuminate\Support\Facades\File;
use Laravel\Passport\Passport;
use Lcobucci\JWT\Encoding\JoseEncoder;
use RuntimeException;
use stdClass;
use Throwable;

/**
 * A public index updated by atomic rename, and one private file per key.
 * Keep both under the provider's persistent key directory, apart from Passport's pair.
 */
final class ApiSigningKeys
{
    private function directory(): string
    {
        return Passport::keyPath('api-keys');
    }

    private function index(): array
    {
        $path = $this->directory().'/index.json';

        return is_file($path) ? json_decode(File::get($path), true, 8, JSON_THROW_ON_ERROR) : [];
    }

    public function published(): array
    {
        return array_values(array_column($this->index(), 'jwk'));
    }

    /** Never create or rotate a key from a web request. */
    public function generate(): string
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 3072]);
        if (! $key || ! openssl_pkey_export($key, $private) || ! ($details = openssl_pkey_get_details($key))) {
            throw new RuntimeException('Could not generate API key.');
        }
        $encoder = new JoseEncoder;
        $members = [
            'e' => $encoder->base64UrlEncode($details['rsa']['e']),
            'kty' => 'RSA',
            'n' => $encoder->base64UrlEncode($details['rsa']['n']),
        ];
        $kid = $encoder->base64UrlEncode(hash('sha256', json_encode($members, JSON_THROW_ON_ERROR), true));

        $this->update(function (array &$index) use ($members, $kid, $private): void {
            if (count($index) >= 32) {
                throw new RuntimeException('Retire old keys before adding another.');
            }
            File::replace($this->directory().'/'.$kid.'.pem', $private, 0600);
            $index[$kid] = ['published' => now()->timestamp, 'jwk' => [...$members, 'kid' => $kid, 'alg' => 'RS256', 'use' => 'sig']];
        });

        return $kid;
    }

    public function activate(string $kid, bool $emergency): void
    {
        $this->update(function (array &$index) use ($kid, $emergency): void {
            if (! isset($index[$kid]) || isset($index[$kid]['activated']) || ! is_file($this->directory().'/'.$kid.'.pem')) {
                throw new RuntimeException('Select a published, unused key.');
            }
            $now = now()->timestamp;
            if (! $emergency && $index[$kid]['published'] + 3600 > $now) {
                throw new RuntimeException('Allow one hour for key publication.');
            }
            foreach ($index as $id => $entry) {
                if (isset($entry['activated']) && ! isset($entry['stopped'])) {
                    if ($emergency) {
                        unset($index[$id]);
                    } else {
                        $index[$id]['stopped'] = $now;
                    }
                }
            }
            $index[$kid]['activated'] = $now;
        });
    }

    public function retire(string $kid): void
    {
        $this->update(function (array &$index) use ($kid): void {
            if (! isset($index[$kid]['stopped']) || $index[$kid]['stopped'] + 900 >= now()->timestamp) {
                throw new RuntimeException('Only inactive keys beyond the access token lifetime can be retired.');
            }
            unset($index[$kid]);
        });
    }

    public function sign(array $claims): string
    {
        foreach ($this->index() as $kid => $entry) {
            if (isset($entry['activated']) && ! isset($entry['stopped'])) {
                $pem = File::get($this->directory().'/'.$kid.'.pem');

                return JWT::encode($claims, $pem, 'RS256', $kid, ['typ' => 'at+jwt']);
            }
        }
        throw new RuntimeException('No active API signing key.');
    }

    /**
     * The claims of an API token this provider signed with a published key, or null.
     *
     * @return array<string, mixed>|null
     */
    public function verify(string $token): ?array
    {
        $published = $this->published();
        if ($published === [] || strlen($token) > 8192) {
            return null;
        }
        $headers = new stdClass;
        $prior = JWT::$timestamp;
        JWT::$timestamp = now()->timestamp;
        try {
            $claims = JWT::decode($token, JWK::parseKeySet(['keys' => $published], 'RS256'), $headers);
            $claims = json_decode(json_encode($claims, JSON_THROW_ON_ERROR), true, 8, JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return null;
        } finally {
            JWT::$timestamp = $prior;
        }

        return ($headers->typ ?? null) === 'at+jwt' && ($headers->alg ?? null) === 'RS256'
            && is_array($claims) && ($claims['iss'] ?? null) === config('auth-manager.issuer') ? $claims : null;
    }

    private function update(callable $change): void
    {
        $directory = $this->directory();
        File::ensureDirectoryExists($directory, 0700);
        $handle = fopen($directory.'/.lock', 'c');
        if (! $handle || ! flock($handle, LOCK_EX)) {
            throw new RuntimeException('Could not lock the API key set.');
        }
        try {
            $before = $index = $this->index();
            $change($index);
            File::replace($directory.'/index.json', json_encode($index, JSON_THROW_ON_ERROR), 0600);
            foreach (array_keys(array_diff_key($before, $index)) as $removed) {
                File::delete($directory.'/'.$removed.'.pem');
            }
        } finally {
            fclose($handle);
        }
    }
}
