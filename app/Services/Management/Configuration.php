<?php

namespace BWH\AuthManager\Services\Management;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\IdentityProvider;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\SignInRuleDomain;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\AccessLists\ApplicationAccessLists;
use BWH\AuthManager\Services\Federation\EmailDomains;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Federation\FederationLimits;
use BWH\AuthManager\Services\OAuthClientGrantService;
use BWH\AuthManager\Services\ProviderAdministrators;
use BWH\AuthManager\Support\StaticApplicationClients;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rule;
use Laravel\Passport\ClientRepository;

/** Additive setup and direct client grants only. No required routing or automatic linking. */
final class Configuration
{
    public const CATALOG = [
        'federation.setup' => 'Create a provider for another Auth Manager and a preferred exact-domain rule. {key,display_name,issuer,client_id,client_secret_reference,callback_issuer_policy: required|advertised|when_present,domain}. Confirmation, passkey fallback, seven days. No secret values.',
        'client.create' => 'Register a confidential identity:read client with one HTTPS callback. {name,redirect_uri}. Secret delivered once outside Code Mode.',
        'grant.add' => 'Give a person direct sign-in to an unmanaged static identity client. {client_id,email}.',
        'grant.remove' => 'Remove a direct grant and revoke tokens. {client_id,email}. Group access and application ACLs are separate.',
    ];

    public function __construct(private FederationLimits $limits, private ProviderAdministrators $admins) {}

    public function preview(string $operation, array $args): array
    {
        $rules = match ($operation) {
            'federation.setup' => [
                'key' => ['regex:'.IdentityProvider::KEY_PATTERN],
                'display_name' => ['max:120'],
                'issuer' => ['max:255'],
                'client_id' => ['max:191'],
                'client_secret_reference' => ['regex:'.FederationLimits::SECRET_REFERENCE_PATTERN],
                'callback_issuer_policy' => [Rule::in(IdentityProvider::CALLBACK_ISSUER_POLICIES)],
                'domain' => ['max:253'],
            ],
            'client.create' => ['name' => ['max:120'], 'redirect_uri' => ['url:https', 'max:512']],
            'grant.add','grant.remove' => ['client_id' => ['uuid'], 'email' => ['email', 'max:255']],
            default => abort(422),
        };
        abort_if(array_diff_key($args, $rules), 422);
        $data = Validator::make($args, array_map(fn ($r) => ['required', 'string', 'not_regex:/[[:cntrl:]]/', ...$r], $rules))->validate();
        $operationData = match ($operation) {
            'federation.setup' => $this->federation($data),
            'client.create' => $this->client($data),
            default => $this->grant($operation, $data),
        };

        return ['operation' => $operation, 'instance' => $this->limits->localIssuer(), 'input' => $data, 'details' => $operationData];
    }

    private function federation(array $data): array
    {
        abort_unless($this->limits->enabled(), 404);
        $domain = EmailDomains::normalizeDomain($data['domain']);
        abort_unless($domain && in_array($data['issuer'], $this->limits->allowedIssuers(), true)
            && $this->limits->issuerRefusal($data['issuer']) === null
            && $this->limits->resolveSecret($data['client_secret_reference']) !== null, 422);
        abort_if(IdentityProvider::where('key', $data['key'])->orWhere('issuer', $data['issuer'])->exists()
            || SignInRuleDomain::where('domain', $domain)->exists(), 409);
        $provider = new IdentityProvider(['key' => $data['key']]);

        return ['domain' => $domain, 'callback' => FederatedSignIn::callbackUrl($provider), 'mode' => 'preferred',
            'upstream_prompt' => 'confirm', 'fallback_mode' => 'always', 'fallback_methods' => ['passkey'], 'refresh_window_days' => 7];
    }

    private function client(array $data): array
    {
        $url = parse_url($data['redirect_uri']);
        abort_unless(is_array($url) && ($url['scheme'] ?? null) === 'https' && ! array_intersect(['user', 'pass', 'query', 'fragment'], array_keys($url))
            && ! str_contains($data['redirect_uri'], chr(92)) && ! str_contains($data['redirect_uri'], '*'), 422);
        abort_if(PassportClient::where('name', $data['name'])->exists(), 409);

        return ['scopes' => ['identity:read'], 'confidential' => true];
    }

    private function grant(string $operation, array $data): array
    {
        $client = PassportClient::findOrFail($data['client_id']);
        $user = User::firstHoldingEmail(User::query(), $data['email']);
        abort_unless($user && ! $user->isTestLogin() && $user->canLogin() && $user->email === $data['email']
            && app(StaticApplicationClients::class)->eligible($client)
            && $client->scopes === ['identity:read']
            && app(ApplicationAccessLists::class)->governing($client->id) === null, 422);
        $record = DB::table('oauth_client_grants')->where('subject', $user->id)->where('oauth_client_id', $client->id)->first();
        abort_unless($operation === 'grant.add' ? $record === null : ($record && $record->direct), 409);

        return ['person' => $user->id, 'version' => (int) $user->credential_version, 'client' => $client->name,
            'callbacks' => $client->redirect_uris, 'scopes' => $client->scopes, 'grant_updated_at' => $record?->updated_at];
    }

    /** Console has its own operator authority. Browser writes always require a fresh admin. */
    public function apply(array $plan, ?Request $browser): array
    {
        abort_if($browser === null && ! app()->runningInConsole(), 403);

        return DB::transaction(function () use ($plan, $browser) {
            $directory = $this->admins->lockDirectory();
            $actor = $browser ? $this->admins->actor($directory, $browser->user(), $browser, recent: true) : null;
            $op = $plan['operation'];
            $data = $plan['input'];
            if (str_starts_with($op, 'grant.')) {
                PassportClient::whereKey($data['client_id'])->lockForUpdate()->firstOrFail();
            }
            abort_unless($plan === $this->preview($op, $data), 409);
            $details = $plan['details'];
            $result = [];
            if ($op === 'federation.setup') {
                unset($data['domain']);
                $provider = IdentityProvider::create([...$data, 'enabled' => true, 'type' => IdentityProvider::TYPE_AUTH_MANAGER]);
                unset($details['callback'],$details['domain']);
                $rule = SignInRule::create([...$details, 'enabled' => true, 'identity_provider_id' => $provider->id]);
                SignInRuleDomain::create(['domain' => $plan['details']['domain'], 'alias' => false, 'sign_in_rule_id' => $rule->id]);
                $result = ['provider' => $provider->key, 'rule' => $rule->id, 'domain' => $plan['details']['domain']];
            } elseif ($op === 'client.create') {
                $client = app(ClientRepository::class)->createAuthorizationCodeGrantClient($data['name'], [$data['redirect_uri']]);
                $secret = $client->plainSecret;
                abort_unless(is_string($secret) && $secret !== '', 500);
                $client->forceFill(['scopes' => ['identity:read']])->save();
                $result = ['client_id' => $client->id];
            } else {
                $grants = app(OAuthClientGrantService::class);
                $id = (string) $details['person'];
                $changed = $op === 'grant.add' ? $grants->grant($id, $data['client_id']) : $grants->revoke($id, $data['client_id']);
                abort_unless($changed, 409);
                $result = ['client_id' => $data['client_id'], 'person' => $id];
            }
            AuthAuditLog::create(['acting_user_id' => $actor?->id, 'event' => 'management_'.str_replace('.', '_', $op),
                'auth_method' => $browser ? 'admin' : 'console', 'succeeded' => true, 'metadata' => $result]);

            return isset($secret) ? $result + ['secret' => $secret] : $result;
        });
    }
}
