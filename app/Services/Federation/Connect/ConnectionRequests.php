<?php

namespace BWH\AuthManager\Services\Federation\Connect;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\ApplicationAccessEntry;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\AccessListAdministration;
use BWH\AuthManager\Services\ApplicationRegistryService;
use BWH\AuthManager\Services\Federation\FederationLimits;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Support\AuthManagerProfile;
use Closure;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;
use Laravel\Passport\ClientRepository;

/**
 * Other Auth Manager instances asking to sign people in through this one
 * (docs/federation.md, "Connecting two instances").
 *
 * Like a device authorization (RFC 8628): the other instance opens a request and gets a secret
 * device code and a short user code. An administrator here enters the user code, sees which
 * instance asks, and approves it. That registers an `identity:read` client with the exact callback
 * from the request, or renews the one already registered with it. Only then can the holder of the
 * device code collect the client's secret.
 *
 * Anyone can open a request in another instance's name, so approving first asks the instance at that
 * address whether the request is its own ({@see InstanceConnections::confirms}).
 *
 * A request lives in the cache for {@see TTL} seconds, again from its approval, and holds no secret:
 * codes are stored as hashes, and a client secret is made only when it is collected.
 *
 * @phpstan-type ConnectionRequest array{status: string, issuer: string, name: string, redirect_uri: string, application: string|null, client_id: string|null, expires_at: int}
 */
final class ConnectionRequests
{
    public const int TTL = 1800;

    /** How often the other instance is asked to check, in seconds. */
    public const int INTERVAL = 5;

    public const string PENDING = 'pending';

    public const string APPROVED = 'approved';

    public const string DENIED = 'denied';

    /** Approve with an empty access list. */
    public const string NOBODY = 'nobody';

    /** No vowels, so no words, and nothing that reads as something else (0/O, 1/I/L). */
    private const string ALPHABET = '23456789BCDFGHJKMNPQRSTVWXYZ';

    private const int CODE_LENGTH = 9;

    public function __construct(
        private readonly FederationLimits $limits,
        private readonly ProviderAdministrators $administrators,
        private readonly ApplicationRegistryService $registry,
        private readonly AccessListAdministration $access,
    ) {}

    /**
     * What another instance reads before it asks to connect.
     *
     * @return array{contract_version: int, issuer: string, name: string, response_issuer: bool}
     */
    public function instance(): array
    {
        return [
            'contract_version' => 1,
            'issuer' => $this->limits->localIssuer(),
            'name' => (string) config('app.name'),
            // Whether authorization responses always carry `iss` (RFC 9207).
            'response_issuer' => config('auth-manager.identity_response_issuer') === true
                || (config('bherila-auth.oauth_server.enabled') === true
                    && config('bherila-auth.oauth_server.authorization_response_issuer.enabled') === true),
        ];
    }

    /** @return array{device_code: string, user_code: string, expires_in: int, interval: int} */
    public function open(string $issuer, string $name, string $redirectUri): array
    {
        $this->assertOwnCallback($issuer, $redirectUri);
        $deviceCode = Str::random(64);
        $userCode = $this->newUserCode();
        $request = [
            'status' => self::PENDING,
            'issuer' => $issuer,
            'name' => $name,
            'redirect_uri' => $redirectUri,
            'application' => null,
            'client_id' => null,
            'expires_at' => now()->getTimestamp() + self::TTL,
        ];
        $id = self::hash($deviceCode);
        Cache::put(self::requestKey($id), $request, self::TTL);
        Cache::put(self::codeKey($userCode), $id, self::TTL);

        return ['device_code' => $deviceCode, 'user_code' => $userCode, 'expires_in' => self::TTL, 'interval' => self::INTERVAL];
    }

    /**
     * Null once the request has expired, or for a code that never existed.
     *
     * @return array{status: string, expires_in: int}|null
     */
    public function status(string $deviceCode): ?array
    {
        $request = $this->read(self::hash($deviceCode));

        return $request === null ? null : ['status' => $request['status'], 'expires_in' => $request['expires_at'] - now()->getTimestamp()];
    }

    /**
     * Hand the approved client to whoever holds the device code. The secret is made now, so nothing
     * here ever stores it. Collecting again before the request expires, after a lost response,
     * replaces the secret.
     *
     * @return array{client_id: string, client_secret: string}|null
     */
    public function collect(Request $http, string $deviceCode): ?array
    {
        $id = self::hash($deviceCode);

        return $this->exclusively($id, function () use ($http, $id): ?array {
            $request = $this->read($id);
            if ($request === null || $request['status'] !== self::APPROVED) {
                return null;
            }

            return DB::connection(config('passport.connection'))->transaction(function () use ($http, $id, $request): ?array {
                $client = PassportClient::query()->whereKey($request['client_id'])->where('revoked', false)->lockForUpdate()->first();
                // Only the latest approval of a client may replace its secret, and only while the client
                // still belongs to the application the administrator approved.
                $registered = $this->registered($request['redirect_uri']);
                if (! $client instanceof PassportClient || ! $this->isLatest($id, $request)
                    || $registered === null || $registered['client'] !== (string) $client->getKey() || $registered['application']->key !== $request['application']) {
                    return null;
                }
                app(ClientRepository::class)->regenerateSecret($client);
                $secret = $client->plainSecret;
                abort_unless(is_string($secret) && $secret !== '', 500);
                $this->audit($http, null, 'federation_connection_collected', $request, ['oauth_client_id' => (string) $client->getKey()]);

                return ['client_id' => (string) $client->getKey(), 'client_secret' => $secret];
            });
        });
    }

    /**
     * The request a user code names, for the administrator to check before approving it.
     *
     * @return array{name: string, issuer: string, redirect_uri: string, expires_at: int, existing: array{key: string, name: string}|null}
     */
    public function describe(Request $http, User $actor, string $userCode): array
    {
        $this->assertRecent($http, $actor);
        $request = $this->pending($this->idFor($userCode));
        $existing = $this->registered($request['redirect_uri']);

        return [
            'name' => $request['name'],
            'issuer' => $request['issuer'],
            'redirect_uri' => $request['redirect_uri'],
            'expires_at' => $request['expires_at'],
            // Connecting again renews this application's client and leaves its access list alone.
            'existing' => $existing === null ? null : ['key' => $existing['application']->key, 'name' => $existing['application']->name],
        ];
    }

    /**
     * Register the other instance as an application whose access list has one entry: who may sign in
     * through it. One already registered with this callback keeps its client and access list.
     *
     * @param  string|null  $renew  the key of the application the administrator was shown as already connected
     * @param  string|null  $access  a principal, or NOBODY to leave the list empty for now; needed for a new application
     */
    public function approve(Request $http, User $actor, string $userCode, ?string $renew, ?string $access, ?int $groupId): RegisteredApplication
    {
        $this->assertRecent($http, $actor);
        $id = $this->idFor($userCode);

        return $this->exclusively($id, function () use ($http, $actor, $id, $userCode, $renew, $access, $groupId): RegisteredApplication {
            $request = $this->pending($id);
            $this->assertAskedBy($id, $request['issuer']);
            [$application, $clientId] = DB::transaction(function () use ($http, $actor, $request, $renew, $access, $groupId): array {
                $this->administrators->actor($this->administrators->lockDirectory(), $actor, $http, recent: true);
                $existing = $this->registered($request['redirect_uri']);
                if (($existing === null ? null : $existing['application']->key) !== $renew) {
                    throw ValidationException::withMessages(['code' => __('What is registered for this instance changed since you looked. Find the code again and check it.')]);
                }
                if ($existing !== null) {
                    $this->audit($http, $actor, 'federation_connection_approved', $request, [
                        'application_key' => $existing['application']->key,
                        'oauth_client_id' => $existing['client'],
                        'redirect_uri' => $request['redirect_uri'],
                        'renewed' => true,
                    ]);

                    return [$existing['application'], $existing['client']];
                }
                if ($access === null) {
                    throw ValidationException::withMessages(['access' => __('Choose who may sign in through this connection.')]);
                }
                $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient($request['name'], [$request['redirect_uri']]);
                $client->forceFill(['scopes' => ['identity:read']])->save();
                $application = $this->registry->save($actor->getKey(), [
                    'key' => $this->newApplicationKey($request['issuer']),
                    'name' => $request['name'],
                    'launch_url' => $request['issuer'],
                    'icon_url' => null,
                    'enabled' => true,
                    'client_ids' => [(string) $client->getKey()],
                ]);
                if ($access !== self::NOBODY) {
                    $this->access->setEntry($http, $actor, $application, $access, ApplicationAccessEntry::EFFECT_ALLOW, $groupId);
                }
                $this->audit($http, $actor, 'federation_connection_approved', $request, [
                    'application_key' => $application->key,
                    'oauth_client_id' => (string) $client->getKey(),
                    'redirect_uri' => $request['redirect_uri'],
                ]);

                return [$application, (string) $client->getKey()];
            });
            // First, or a status check in between would find the approval already superseded.
            Cache::put(self::latestKey($clientId), $id, self::TTL);
            // A new period to finish in, however long the approval took.
            $this->write($id, [...$request, 'status' => self::APPROVED, 'application' => $application->key, 'client_id' => $clientId,
                'expires_at' => now()->getTimestamp() + self::TTL]);
            Cache::forget(self::codeKey(self::normalize($userCode)));

            return $application;
        });
    }

    public function deny(Request $http, User $actor, string $userCode): void
    {
        $id = $this->idFor($userCode);
        $this->exclusively($id, function () use ($http, $actor, $id, $userCode): void {
            $request = $this->pending($id);
            DB::transaction(function () use ($http, $actor, $request): void {
                $this->administrators->actor($this->administrators->lockDirectory(), $actor, $http, recent: true);
                $this->audit($http, $actor, 'federation_connection_denied', $request);
            });
            $this->write($id, [...$request, 'status' => self::DENIED]);
            Cache::forget(self::codeKey(self::normalize($userCode)));
        });
    }

    /** Codes are read aloud and typed: case, spaces and dashes don't matter. */
    public static function normalize(string $userCode): string
    {
        return strtoupper((string) preg_replace('/[\s\-\x{2010}-\x{2015}]+/u', '', $userCode));
    }

    /**
     * The callback must be the federation callback of the instance that asks, so an administrator who
     * recognizes the address knows where people and codes go.
     */
    private function assertOwnCallback(string $issuer, string $redirectUri): void
    {
        try {
            AuthManagerProfile::validatedAbsoluteUrl($issuer, 'The issuer');
            AuthManagerProfile::validatedAbsoluteUrl($redirectUri, 'The callback');
        } catch (InvalidArgumentException) {
            throw ValidationException::withMessages(['issuer' => __('The issuer and callback must be absolute HTTPS URLs.')]);
        }
        if ($this->limits->isLocal($issuer)) {
            throw ValidationException::withMessages(['issuer' => __('An instance cannot connect to itself.')]);
        }
        if (str_ends_with($issuer, '/')
            || ! str_starts_with($redirectUri, $issuer.'/')
            || preg_match('~\A/login/federation/[a-z][a-z0-9-]{0,63}/callback\z~', substr($redirectUri, strlen($issuer))) !== 1) {
            throw ValidationException::withMessages(['redirect_uri' => __('The callback must be the federation callback at the issuer\'s own address.')]);
        }
    }

    /**
     * The application and client a connection with this exact callback already has.
     *
     * @return array{application: RegisteredApplication, client: string}|null
     */
    private function registered(string $redirectUri): ?array
    {
        foreach (RegisteredApplication::query()->with('clients')->orderBy('id')->get() as $application) {
            foreach ($application->clients as $client) {
                if (! $client->revoked && $client->confidential() && $client->redirect_uris === [$redirectUri] && $client->scopes === ['identity:read']) {
                    return ['application' => $application, 'client' => (string) $client->getKey()];
                }
            }
        }

        return null;
    }

    /**
     * The instance at the address must say the request is its own. It is asked by the hash of the
     * device code, which gives nothing away, and only for requests it opened at this instance.
     */
    private function assertAskedBy(string $id, string $issuer): void
    {
        $url = $issuer.'/api/federation/connections/confirm';
        $outbound = $this->limits->outbound(Http::acceptJson()->asJson()->withoutRedirecting()->connectTimeout(5)->timeout(10), $url, $issuer);
        if ($outbound === null) {
            throw ValidationException::withMessages(['code' => __(':issuer was not found on the public internet, so nothing was approved. For an instance on a private network, list it in AUTH_MANAGER_FEDERATION_ISSUERS on this server.', ['issuer' => $issuer])]);
        }
        try {
            $answer = $outbound->post($url, ['request' => $id, 'issuer' => $this->limits->localIssuer()]);
            $confirmed = $answer->successful() && $answer->json('confirmed') === true;
        } catch (ConnectionException) {
            $confirmed = false;
        }
        if (! $confirmed) {
            throw ValidationException::withMessages(['code' => __(':issuer did not confirm that it asked for this, so nothing was approved. Check that the code comes from its administrator, and that this server can reach that address.', ['issuer' => $issuer])]);
        }
    }

    private function assertRecent(Request $http, User $actor): void
    {
        DB::transaction(fn () => $this->administrators->actor($this->administrators->lockDirectory(), $actor, $http, recent: true));
    }

    private function idFor(string $userCode): string
    {
        $id = Cache::get(self::codeKey(self::normalize($userCode)));

        return is_string($id) ? $id : $this->unknownCode();
    }

    /** @return ConnectionRequest */
    private function pending(string $id): array
    {
        $request = $this->read($id);

        return $request !== null && $request['status'] === self::PENDING ? $request : $this->unknownCode();
    }

    private function unknownCode(): never
    {
        throw ValidationException::withMessages(['code' => __('No connection is waiting with this code. Codes last 30 minutes and work once.')]);
    }

    /** @return ConnectionRequest|null */
    private function read(string $id): ?array
    {
        $request = Cache::get(self::requestKey($id));

        return is_array($request) && ($request['expires_at'] ?? 0) > now()->getTimestamp()
            && ($request['status'] !== self::APPROVED || $this->isLatest($id, $request)) ? $request : null;
    }

    /**
     * Whether no later request for the same client was approved since.
     *
     * @param  ConnectionRequest  $request
     */
    private function isLatest(string $id, array $request): bool
    {
        return Cache::get(self::latestKey((string) $request['client_id'])) === $id;
    }

    /** @param ConnectionRequest $request */
    private function write(string $id, array $request): void
    {
        Cache::put(self::requestKey($id), $request, max(1, $request['expires_at'] - now()->getTimestamp()));
    }

    /**
     * @template T
     *
     * @param  Closure(): T  $work
     * @return T
     */
    private function exclusively(string $id, Closure $work): mixed
    {
        return Cache::lock('auth-manager:federation-connection:lock:'.$id, 30)->block(15, $work);
    }

    private function newUserCode(): string
    {
        $code = '';
        for ($i = 0; $i < self::CODE_LENGTH; $i++) {
            $code .= self::ALPHABET[random_int(0, strlen(self::ALPHABET) - 1)];
        }

        return implode('-', str_split($code, 3));
    }

    private function newApplicationKey(string $issuer): string
    {
        $base = InstanceName::key($issuer);
        for ($key = $base, $n = 2; RegisteredApplication::query()->where('key', $key)->exists(); $n++) {
            $key = $base.'-'.$n;
        }

        return $key;
    }

    /**
     * @param  ConnectionRequest  $request
     * @param  array<string, mixed>  $extra
     */
    private function audit(Request $http, ?User $actor, string $event, array $request, array $extra = []): void
    {
        AuthAuditLog::create([
            'user_id' => null,
            'acting_user_id' => $actor?->getKey(),
            'email' => null,
            'event' => $event,
            'auth_method' => $actor === null ? 'device_code' : 'admin',
            'succeeded' => true,
            'ip_address' => ClientIp::resolve($http),
            'user_agent' => $http->userAgent(),
            'session_id' => $http->hasSession() ? $http->session()->getId() : null,
            'metadata' => ['issuer' => $request['issuer'], ...$extra],
        ]);
    }

    private static function hash(string $code): string
    {
        return hash('sha256', $code);
    }

    private static function requestKey(string $id): string
    {
        return 'auth-manager:federation-connection:request:'.$id;
    }

    private static function latestKey(string $clientId): string
    {
        return 'auth-manager:federation-connection:latest:'.$clientId;
    }

    private static function codeKey(string $userCode): string
    {
        return 'auth-manager:federation-connection:code:'.self::hash(self::normalize($userCode));
    }
}
