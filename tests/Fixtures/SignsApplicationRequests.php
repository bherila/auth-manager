<?php

namespace Tests\Fixtures;

use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Invitations\ApplicationActorAssertionVerifier;
use BWH\AuthManager\Support\ApplicationInvitations;
use DateTimeImmutable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Passport;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Builder;

/**
 * Calls from an application's client, as the package client makes them: a client credentials token
 * and an actor assertion over the exact URL and body. The using test defines `ISSUER` and an
 * `$actor`, the default subject of every assertion.
 */
trait SignsApplicationRequests
{
    private string $oauthKeyDirectory;

    /** @var array<string, string> private PEM by application */
    private array $privateKeys = [];

    /** @var array<string, string> public key file by application */
    private array $publicKeyPaths = [];

    /** @var array<string, PassportClient> */
    private array $clients = [];

    /** @var array<string, string> */
    private array $tokens = [];

    /**
     * Passport keys, and for each application a registration, a confidential client and an
     * assertion key pair.
     *
     * @param  array<string, string>  $applications  name by registry key
     * @return list<string> the `keys_environment` entries
     */
    private function setUpApplicationClients(array $applications): array
    {
        config()->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
        $this->oauthKeyDirectory = storage_path('framework/testing/oauth-'.Str::uuid());
        File::ensureDirectoryExists($this->oauthKeyDirectory, 0700);
        [$private, $public] = $this->keyPair();
        File::put($this->oauthKeyDirectory.'/oauth-private.key', $private);
        File::put($this->oauthKeyDirectory.'/oauth-public.key', $public);
        chmod($this->oauthKeyDirectory.'/oauth-private.key', 0600);
        chmod($this->oauthKeyDirectory.'/oauth-public.key', 0600);
        Passport::loadKeysFrom($this->oauthKeyDirectory);

        $keyEntries = [];
        foreach ($applications as $key => $name) {
            [$this->privateKeys[$key], $publicKey] = $this->keyPair();
            $this->publicKeyPaths[$key] = $this->oauthKeyDirectory."/{$key}-public.pem";
            File::put($this->publicKeyPaths[$key], $publicKey);
            $keyEntries[] = "{$key}|{$key}-v1|".$this->publicKeyPaths[$key];
            $this->clients[$key] = PassportClient::create(['id' => (string) Str::uuid(), 'name' => "{$name} Client",
                'secret' => "{$key}-secret", 'grant_types' => ['authorization_code', 'refresh_token', 'client_credentials'],
                'redirect_uris' => ["https://{$key}.example.test/callback"], 'revoked' => false]);
            RegisteredApplication::create(['key' => $key, 'name' => $name, 'launch_url' => "https://{$key}.example.test", 'enabled' => true])
                ->clients()->attach($this->clients[$key]->id);
        }

        return $keyEntries;
    }

    private function tearDownApplicationClients(): void
    {
        Passport::$keyPath = null;
        File::deleteDirectory($this->oauthKeyDirectory);
    }

    /**
     * POST exactly this body, as the package client would: a client credentials token and an actor
     * assertion over the exact URL and body.
     */
    private function send(string $path, string $body, string $application = 'example-app', User|string|null $actor = null, ?string $token = null, ?string $assertion = null, ?string $keyId = null): TestResponse
    {
        $assertion ??= $this->assertion(['body' => $body, 'aud' => self::ISSUER.$path, 'sub' => $actor === null ? null : (string) ($actor instanceof User ? $actor->id : $actor)], $application, $keyId);
        $token ??= $this->token($application);
        $headers = ['CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json'];
        if ($token !== '') {
            $headers['HTTP_AUTHORIZATION'] = 'Bearer '.$token;
        }
        if ($assertion !== '') {
            $headers['HTTP_ACTOR_ASSERTION'] = $assertion;
        }

        return $this->call('POST', $path, [], [], [], $headers, $body);
    }

    /** @param array<string, mixed> $claims */
    private function assertion(array $claims = [], string $application = 'example-app', ?string $keyId = null): string
    {
        $now = time();
        $iat = $claims['iat'] ?? $now;
        $builder = Builder::new(new JoseEncoder, ChainedFormatter::withUnixTimestampDates())
            ->withHeader('typ', $claims['typ'] ?? ApplicationActorAssertionVerifier::TYPE)
            ->withHeader('kid', $claims['kid'] ?? $keyId ?? "{$application}-v1")
            ->issuedBy($claims['iss'] ?? $this->clients[$application]->id)
            ->relatedTo($claims['sub'] ?? (string) $this->actor->id)
            ->permittedFor($claims['aud'] ?? self::ISSUER.'/api/application-invitations')
            ->issuedAt(new DateTimeImmutable('@'.$iat))
            ->expiresAt(new DateTimeImmutable('@'.($claims['exp'] ?? $iat + 60)))
            ->identifiedBy(bin2hex(random_bytes(32)))
            ->withClaim('method', 'POST')
            ->withClaim('body_sha256', hash('sha256', $claims['body'] ?? '{}'));
        foreach ($claims['extra'] ?? [] as $name => $value) {
            $builder = $builder->withClaim($name, $value);
        }

        return $builder->getToken(new Sha256, InMemory::plainText($claims['key'] ?? $this->privateKeys[$application]))->toString();
    }

    private function token(string $application): string
    {
        return $this->tokens[$application] ??= $this->issueToken($application);
    }

    private function issueToken(string $application, string $scope = ApplicationInvitations::SCOPE): string
    {
        $response = $this->post('/oauth/token', array_filter(['grant_type' => 'client_credentials', 'client_id' => $this->clients[$application]->id,
            'client_secret' => "{$application}-secret", 'scope' => $scope], fn ($value): bool => $value !== ''))->assertOk();

        return (string) $response->json('access_token');
    }

    private function grant(User $user, string $application): void
    {
        DB::table('oauth_client_grants')->insert(['oauth_client_id' => $this->clients[$application]->id, 'subject' => $user->id,
            'created_at' => now(), 'updated_at' => now()]);
    }

    /** @return array{0: string, 1: string} private and public PEM */
    private function keyPair(): array
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key, $private);

        return [$private, openssl_pkey_get_details($key)['key']];
    }
}
