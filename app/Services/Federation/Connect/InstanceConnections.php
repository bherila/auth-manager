<?php

namespace BWH\AuthManager\Services\Federation\Connect;

use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Federation\FederationLimits;
use BWH\AuthManager\Services\Federation\IdentityProviders;
use BWH\AuthManager\Services\Federation\SignInRules;
use BWH\AuthManager\Services\ProviderAdministrators;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Response;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;

/**
 * Connecting this instance to another one that will sign people in (docs/federation.md,
 * "Connecting two instances"): the asking half of {@see ConnectionRequests}.
 *
 * What the other instance says about itself is read once, when the connection starts. The request
 * waits in the cache, encrypted, one for each administrator: it holds the device code, which can
 * collect the client's secret once the other side approves. It is not in the session, which a status
 * check answered late would write back after the connection is finished or cancelled.
 *
 * Each connection has an id, which the page sends back, so a page left open on an earlier one can't
 * act on the one that replaced it.
 *
 * @phpstan-type Connection array{id: string, issuer: string, name: string, response_issuer: bool, key: string, reconnect: bool, device_code: string, user_code: string, expires_at: int, interval: int}
 */
final class InstanceConnections
{
    /** Longer than a request and its approval last together ({@see ConnectionRequests::TTL}), so the other side says when it is over. */
    private const int TTL = 7200;

    public function __construct(
        private readonly FederationLimits $limits,
        private readonly ProviderAdministrators $administrators,
        private readonly IdentityProviders $providers,
        private readonly SignInRules $rules,
    ) {}

    /** @return array<string, mixed>|null the connection this administrator is waiting on, without its device code */
    public function current(User $actor): ?array
    {
        $connection = $this->read($actor->getKey());

        return $connection === null ? null : [
            'id' => $connection['id'],
            'issuer' => $connection['issuer'],
            'name' => $connection['name'],
            'response_issuer' => $connection['response_issuer'],
            // Renewing an existing provider's client: its rules and linked people stay.
            'reconnect' => $connection['reconnect'],
            'user_code' => $connection['user_code'],
            'expires_at' => $connection['expires_at'],
            'interval' => $connection['interval'],
        ];
    }

    public function start(Request $http, User $actor, string $address): void
    {
        $this->assertRecent($http, $actor);
        $issuer = self::issuerFrom($address);
        $refusal = $this->limits->issuerRefusal($issuer);
        if ($refusal !== null) {
            throw ValidationException::withMessages(['issuer' => $refusal]);
        }
        $existing = $this->provider($issuer);

        $instance = $this->ask($issuer, 'instance')->json();
        if (! is_array($instance) || ($instance['contract_version'] ?? null) !== 1 || ! is_string($instance['issuer'] ?? null)
            || ! is_bool($instance['response_issuer'] ?? null) || ! self::isName($instance['name'] ?? null)) {
            $this->unanswered();
        }
        // Everything it signs says it comes from the issuer it names, so that is the address to use.
        if ($instance['issuer'] !== $issuer) {
            throw ValidationException::withMessages(['issuer' => __('That instance calls itself :issuer. Enter that address instead.', ['issuer' => mb_substr($instance['issuer'], 0, 255)])]);
        }

        $key = $existing->key ?? $this->newProviderKey($issuer);
        $callback = str_replace('{key}', $key, FederatedSignIn::callbackTemplate());
        if (! str_starts_with($callback, $this->limits->localIssuer().'/')) {
            throw ValidationException::withMessages(['issuer' => __('This site is open at an address other than its issuer, :issuer. Open it there and try again.', ['issuer' => $this->limits->localIssuer()])]);
        }
        $opened = $this->ask($issuer, 'connections', [
            'issuer' => $this->limits->localIssuer(),
            'name' => mb_substr((string) config('app.name'), 0, 120),
            'redirect_uri' => $callback,
        ])->json();
        if (! is_array($opened) || ! is_string($opened['device_code'] ?? null) || preg_match('/\A[A-Za-z0-9]{32,128}\z/', $opened['device_code']) !== 1
            || ! is_string($opened['user_code'] ?? null) || preg_match('/\A[A-Z0-9-]{6,20}\z/', $opened['user_code']) !== 1
            || ! is_int($opened['expires_in'] ?? null) || ! is_int($opened['interval'] ?? null)) {
            $this->unanswered();
        }

        Cache::put(self::askedKey(hash('sha256', $opened['device_code'])), $actor->getKey(), self::TTL);
        $this->write($actor, [
            'id' => Str::random(20),
            'issuer' => $issuer,
            'name' => $instance['name'],
            'response_issuer' => $instance['response_issuer'],
            'key' => $key,
            'reconnect' => $existing !== null,
            'device_code' => $opened['device_code'],
            'user_code' => $opened['user_code'],
            'expires_at' => now()->getTimestamp() + max(60, min(3600, $opened['expires_in'])),
            'interval' => max(3, min(60, $opened['interval'])),
        ]);
    }

    /** What the other side has decided: pending, approved, denied or expired. */
    public function status(User $actor, string $id): string
    {
        $connection = $this->pending($actor, $id);
        $status = $this->ask($connection['issuer'], 'connections/status', ['device_code' => $connection['device_code']])->json('status');

        return in_array($status, ['pending', 'approved', 'denied', 'expired'], true) ? $status : $this->unanswered();
    }

    /**
     * Collect the client the other side registered, then add the provider and its first rule
     * together, or give an existing provider its new client. If that fails, finishing again collects
     * a new secret.
     *
     * @param  array{applies_to: list<string>, enabled: bool, mode: string, upstream_prompt: string, fallback_mode: string, fallback_methods: list<string>, refresh_window_days: int, automatic_linking: bool}|null  $rule
     * @return array{provider: IdentityProvider, rule: SignInRule|null}
     */
    public function finish(Request $http, User $actor, string $id, ?array $rule): array
    {
        $this->assertRecent($http, $actor);

        $issuer = $this->pending($actor, $id)['issuer'];

        // One at a time for an instance, whoever asks: collecting replaces the secret, so an earlier
        // answer must not be stored over a later one.
        try {
            return Cache::lock('auth-manager:federation-connection:finish:'.hash('sha256', $issuer), 60)
                ->block(15, function () use ($http, $actor, $id, $rule): array {
                    $connection = $this->pending($actor, $id);
                    $existing = $this->provider($connection['issuer']);
                    if ($connection['reconnect'] ? $existing?->key !== $connection['key'] : $existing !== null) {
                        throw ValidationException::withMessages(['issuer' => __('The identity providers here changed since this connection started. Start again.')]);
                    }
                    if ($existing === null && $rule === null) {
                        throw ValidationException::withMessages(['applies_to' => __('Enter who signs in there: a domain or an email address.')]);
                    }
                    $created = $this->collect($http, $actor, $connection, $existing, $rule);
                    $this->cancel($actor, $id);

                    return $created;
                });
        } catch (LockTimeoutException) {
            throw ValidationException::withMessages(['issuer' => __('This instance is being connected in another window. Wait a minute, then try again.')]);
        }
    }

    /**
     * @param  Connection  $connection
     * @param  array{applies_to: list<string>, enabled: bool, mode: string, upstream_prompt: string, fallback_mode: string, fallback_methods: list<string>, refresh_window_days: int, automatic_linking: bool}|null  $rule
     * @return array{provider: IdentityProvider, rule: SignInRule|null}
     */
    private function collect(Request $http, User $actor, array $connection, ?IdentityProvider $existing, ?array $rule): array
    {
        $client = $this->ask($connection['issuer'], 'connections/collect', ['device_code' => $connection['device_code']])->json();
        if (! is_array($client) || ! is_string($client['client_id'] ?? null) || preg_match('/\A[A-Za-z0-9-]{1,191}\z/', $client['client_id']) !== 1
            || ! is_string($client['client_secret'] ?? null) || $client['client_secret'] === '' || strlen($client['client_secret']) > 255) {
            $this->unanswered();
        }

        if ($existing !== null) {
            return ['provider' => $this->providers->update($http, $actor, $existing, [
                'client_id' => $client['client_id'],
                'client_secret_reference' => null,
                ...($connection['response_issuer'] ? ['callback_issuer_policy' => 'required'] : []),
            ], $client['client_secret']), 'rule' => null];
        }

        return DB::transaction(function () use ($http, $actor, $connection, $client, $rule): array {
            $provider = $this->providers->create($http, $actor, [
                'key' => $connection['key'],
                'display_name' => $connection['name'],
                'type' => IdentityProvider::TYPE_AUTH_MANAGER,
                'issuer' => $connection['issuer'],
                'client_id' => $client['client_id'],
                'client_secret_reference' => null,
                'enabled' => true,
                // Read once and kept: the check does not depend on that page answering later.
                'callback_issuer_policy' => $connection['response_issuer'] ? 'required' : 'when_present',
            ], $client['client_secret']);

            return ['provider' => $provider, 'rule' => $this->rules->create($http, $actor, $provider, $rule)];
        }, 3);
    }

    /** Forget the request here. The other side's copy expires by itself. */
    public function cancel(User $actor, string $id): void
    {
        Cache::forget(self::connectionKey($actor->getKey(), $id));
    }

    /**
     * Whether this instance opened a request at another, which asks before it approves it. A request
     * that was cancelled, finished or replaced no longer counts.
     *
     * @param  string  $request  the SHA-256 of its device code
     */
    public function confirms(string $request, string $issuer): bool
    {
        $actor = Cache::get(self::askedKey($request));
        $connection = is_int($actor) || is_string($actor) ? $this->read($actor) : null;

        return $connection !== null && $connection['issuer'] === $issuer && hash_equals(hash('sha256', $connection['device_code']), $request);
    }

    /** The issuer for an address as people type it: without a scheme, or with a trailing slash. */
    private static function issuerFrom(string $address): string
    {
        $address = rtrim(trim($address), '/');
        if (! str_contains($address, '://')) {
            $address = 'https://'.$address;
        }

        return (string) preg_replace_callback('~\A[^/]+//[^/]+~', static fn (array $origin): string => strtolower($origin[0]), $address);
    }

    private static function isName(mixed $name): bool
    {
        return is_string($name) && trim($name) !== '' && mb_strlen($name) <= 120 && preg_match('/\p{C}/u', $name) === 0;
    }

    /** @param array<string, string>|null $body a write when given, a read otherwise */
    private function ask(string $issuer, string $path, ?array $body = null): Response
    {
        $url = $issuer.'/api/federation/'.$path;
        $request = $this->limits->outbound(Http::acceptJson()->withoutRedirecting()->connectTimeout(5)->timeout(10), $url, $issuer);
        if ($request === null) {
            throw ValidationException::withMessages(['issuer' => __('That address was not found on the public internet. Check it. For an instance on a private network, list it in AUTH_MANAGER_FEDERATION_ISSUERS on this server.')]);
        }
        try {
            $response = $body === null ? $request->get($url) : $request->asJson()->post($url, $body);
        } catch (ConnectionException) {
            throw ValidationException::withMessages(['issuer' => __('That address did not answer. Check it, then try again.')]);
        }
        if ($response->status() === 429 || $response->serverError()) {
            throw ValidationException::withMessages(['issuer' => __('The other instance is busy or unavailable. Wait a minute, then try again.')]);
        }
        if ($response->status() === 409) {
            throw ValidationException::withMessages(['issuer' => __('The other side has not approved this connection, or the approval expired. Start again.')]);
        }

        return $response->successful() ? $response : $this->unanswered();
    }

    private function provider(string $issuer): ?IdentityProvider
    {
        return IdentityProvider::query()->where('type', IdentityProvider::TYPE_AUTH_MANAGER)->where('issuer', $issuer)->get()
            ->first(static fn (IdentityProvider $provider): bool => $provider->issuer === $issuer);
    }

    private function unanswered(): never
    {
        throw ValidationException::withMessages(['issuer' => __('That address did not answer as an Auth Manager that takes connections. Check it, and that federation is on there (AUTH_MANAGER_FEDERATION_ENABLED).')]);
    }

    private function newProviderKey(string $issuer): string
    {
        $base = InstanceName::key($issuer);
        for ($key = $base, $n = 2; IdentityProvider::query()->where('key', $key)->exists(); $n++) {
            $key = $base.'-'.$n;
        }

        return $key;
    }

    private function assertRecent(Request $http, User $actor): void
    {
        DB::transaction(fn () => $this->administrators->actor($this->administrators->lockDirectory(), $actor, $http, recent: true));
    }

    /** @return Connection */
    private function pending(User $actor, string $id): array
    {
        $connection = $this->read($actor->getKey()) ?? throw ValidationException::withMessages(['issuer' => __('No connection is in progress. Start again.')]);
        if ($connection['id'] !== $id) {
            throw ValidationException::withMessages(['issuer' => __('You started another connection since, in another tab or window. Reload this page to see it.')]);
        }

        return $connection;
    }

    /** @return Connection|null */
    private function read(int|string $actor): ?array
    {
        $id = Cache::get(self::currentKey($actor));
        $stored = is_string($id) ? Cache::get(self::connectionKey($actor, $id)) : null;
        try {
            $connection = is_string($stored) ? json_decode(Crypt::decryptString($stored), true) : null;
        } catch (DecryptException) {
            return null;
        }

        return is_array($connection) ? $connection : null;
    }

    /**
     * Each connection has an entry of its own, and another names the current one. So cancelling or
     * finishing one can never remove another that starts at the same moment.
     *
     * @param  Connection  $connection
     */
    private function write(User $actor, array $connection): void
    {
        Cache::put(self::connectionKey($actor->getKey(), $connection['id']), Crypt::encryptString(json_encode($connection, JSON_THROW_ON_ERROR)), self::TTL);
        Cache::put(self::currentKey($actor->getKey()), $connection['id'], self::TTL);
    }

    private static function currentKey(int|string $actor): string
    {
        return 'auth-manager:federation-connection:current:'.$actor;
    }

    private static function connectionKey(int|string $actor, string $id): string
    {
        return 'auth-manager:federation-connection:asking:'.$actor.':'.hash('sha256', $id);
    }

    private static function askedKey(string $request): string
    {
        return 'auth-manager:federation-connection:asked:'.$request;
    }
}
