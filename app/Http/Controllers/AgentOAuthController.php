<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\OAuth\Server\DynamicClientRegistrationValidator;
use BWH\Auth\OAuth\Server\InvalidClientMetadata;
use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\ApiConsent;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\AgentAccess;
use BWH\AuthManager\Services\ApiAuthorization\AgentCredentials;
use BWH\AuthManager\Services\ApiAuthorization\ApiConsents;
use BWH\AuthManager\Services\ApiAuthorization\ApplicationEligibility;
use BWH\AuthManager\Services\ApiAuthorization\ClientFingerprint;
use BWH\AuthManager\Services\ApiAuthorization\EligibilityDecision;
use BWH\AuthManager\Services\ApiAuthorization\PersonalTokens;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Support\Mount;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Str;

final class AgentOAuthController
{
    private const PRIVATE_HEADERS = [
        'Cache-Control' => 'private, no-store',
        'Pragma' => 'no-cache',
        'Referrer-Policy' => 'no-referrer',
        'X-Frame-Options' => 'DENY',
    ];

    public function metadata(): JsonResponse
    {
        $issuer = config('auth-manager.issuer');

        return response()->json([
            'issuer' => $issuer,
            'jwks_uri' => $issuer.'/.well-known/jwks.json',
            'authorization_endpoint' => $issuer.'/oauth/agents/authorize',
            'registration_endpoint' => $issuer.'/oauth/agents/register',
            'token_endpoint' => $issuer.'/oauth/agents/token',
            'revocation_endpoint' => $issuer.'/oauth/agents/revoke',
            'introspection_endpoint' => $issuer.'/oauth/agents/introspect',
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'response_types_supported' => ['code'],
            'token_endpoint_auth_methods_supported' => ['none'],
            'revocation_endpoint_auth_methods_supported' => ['none'],
            'introspection_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post'],
            'code_challenge_methods_supported' => ['S256'],
            'authorization_response_iss_parameter_supported' => true,
            'scopes_supported' => AgentAccess::offeredScopes(),
        ], 200, ['Cache-Control' => 'public, max-age=300']);
    }

    public function register(Request $request, DynamicClientRegistrationValidator $validator): JsonResponse
    {
        try {
            $client = $validator->validate($request, AgentAccess::offeredScopes());
        } catch (InvalidClientMetadata $e) {
            return response()->json(['error' => 'invalid_client_metadata', 'error_description' => $e->getMessage()], 400, self::PRIVATE_HEADERS);
        }
        // A registration is not bound to an API, but one that cannot connect is useless.
        if (! in_array('mcp:use', $client->scopes, true)) {
            return $this->error('invalid_scope');
        }

        foreach ($client->redirectUris as $redirect) {
            if (str_contains($redirect, '*') || (str_starts_with(strtolower($redirect), 'http:') && strtolower((string) parse_url($redirect, PHP_URL_HOST)) === 'localhost')) {
                return $this->error('invalid_redirect_uri');
            }
        }
        $software = ClientFingerprint::softwareId($request->json('software_id'));
        $fingerprint = ClientFingerprint::of($software, $client->clientName, $client->redirectUris);
        if (ClientFingerprint::denied($fingerprint)) {
            return response()->json(['error' => 'invalid_client_metadata', 'error_description' => 'This server does not accept this client.'], 400, self::PRIVATE_HEADERS);
        }
        $id = (string) Str::uuid();
        $lock = Cache::lock('api-registration:'.hash('sha256', config('auth-manager.issuer')), 10);
        abort_unless($lock->get(), 429, '', ['Retry-After' => '60']);
        try {
            $unbound = DB::table('api_agents')->whereNull('user_id');
            if ($unbound->count() >= 500) {
                $oldest = (clone $unbound)->where('created_at', '<', now()->subMinutes(15))->oldest()->value('id');
                abort_unless($oldest && $unbound->where('id', $oldest)->delete(), 429, '', ['Retry-After' => '60']);
            }
            DB::table('api_agents')->insert([
                'id' => $id, 'name' => $client->clientName,
                'redirect_uris' => json_encode($client->redirectUris, JSON_THROW_ON_ERROR),
                'software_id' => $software, 'fingerprint' => $fingerprint,
                'created_at' => now(), 'updated_at' => now(),
            ]);
        } finally {
            $lock->release();
        }

        $metadata = $client->responseMetadata($id, now()->timestamp);
        if ($request->json('scope') === null) {
            // The validator fills in every API's scopes. A client told it holds those asks one API for
            // all of them and gets invalid_scope, so leave them to that API's own documents.
            unset($metadata['scope']);
        }

        return response()->json($metadata, 201, self::PRIVATE_HEADERS);
    }

    public function authorize(Request $request, AgentAccess $access, ApplicationEligibility $eligibility, ApiConsents $consents, AgentCredentials $oauth): Response|JsonResponse|RedirectResponse
    {
        $validator = Validator::make($request->query(), [
            'client_id' => ['required', 'uuid'],
            'response_type' => ['required', 'string', 'in:code'],
            'redirect_uri' => ['required', 'string', 'max:2048'],
            'code_challenge_method' => ['required', 'string', 'in:S256'],
            'code_challenge' => ['required', 'string', 'regex:/\A[A-Za-z0-9_-]{43}\z/'],
            'state' => ['sometimes', 'string', 'max:2048'],
        ]);
        if ($validator->fails()) {
            return $this->error('invalid_request');
        }
        if ($error = $this->targetError($request)) {
            return $error;
        }

        $target = $access->target($request);
        if (! $target) {
            return $this->error('invalid_target');
        }
        $scopes = ApiConsents::requested($request->query('scope'), $target);
        if ($scopes === null) {
            return $this->error('invalid_scope');
        }
        $input = $validator->validated();
        $client = DB::table('api_agents')->find($input['client_id']);
        if (! $client || $client->id !== $input['client_id']
            || ! $this->matchesRedirect($input['redirect_uri'], $client->redirect_uris)) {
            return $this->error('invalid_request');
        }

        $user = $request->user();
        abort_if(app(FederationPolicy::class)->websiteOnly($request) || ! $access->eligible($user, $target), 403);
        if ($client->user_id !== null && (string) $client->user_id !== (string) $user->id) {
            return $this->refuse($request, $input, $target, $client->name,
                __('This connection belongs to another account. Connect again from the client so that it registers for yours.'));
        }
        if ($client->user_id === null && DB::table('api_agents')->where('user_id', $user->id)->count() >= AgentCredentials::REGISTRATION_LIMIT) {
            return $this->refuse($request, $input, $target, $client->name,
                __('Your account already has :count registered clients, the most it may have. Disconnect or forget one, then connect again.', ['count' => AgentCredentials::REGISTRATION_LIMIT]), connections: true);
        }
        // A space-separated list, such as `login consent`.
        $prompts = $request->string('prompt')->explode(' ')->filter()->values()->all();
        $authentication = AuthenticationContext::for($request, $user);
        if (! $authentication) {
            abort_if(in_array('login', $prompts, true), 403);

            return redirect()->to($request->fullUrlWithQuery(['prompt' => implode(' ', [...$prompts, 'login'])]));
        }
        unset($authentication['presentation']);
        $decision = $eligibility->fresh($user, $target, $scopes);
        $pending = [
            'version' => (int) $user->credential_version,
            'owner' => $request->user()->id, 'input' => $input,
            'authentication' => $authentication, 'scopes' => $decision->scopes,
            'resource' => $target['resource'], 'api' => $target['api'], 'policy_hash' => $target['policy_hash'],
            'entry_hash' => AgentAccess::entryHash($target['api'], $target['definition']),
        ];
        // An unrevoked consent for the same text, scopes and redirect covers the request. Dynamic
        // clients never skip a first consent, whatever the API's first-party policy says.
        if ($decision->scopes !== [] && ! in_array('consent', $prompts, true)
            && $consents->skipsScreen($user, $client->id, $target['api'], $target['definition'], $decision->scopes, $input['redirect_uri'])) {
            $code = $oauth->authorize($user, $pending, $decision);
            // The event AuditOAuthAuthorization records for an approval, with why no screen was shown.
            AuthAuditLog::create([
                'user_id' => $user->getKey(), 'email' => $user->email,
                'event' => AuthAuditLog::EVENT_LOGIN_SUCCEEDED, 'auth_method' => 'oauth_authorize', 'succeeded' => true,
                'reason' => ApiConsents::ALREADY_GIVEN,
                'ip_address' => ClientIp::resolve($request), 'user_agent' => $request->userAgent(),
                'session_id' => $request->session()->getId(),
                'metadata' => ['client_id' => $client->id, 'api' => $target['api']],
            ]);

            return $this->respond($input, ['code' => $code]);
        }

        return $this->present($request, $pending, $target, $decision, $client->name);
    }

    /** A page saying why this registration cannot be used. Its button returns `access_denied` to the client. */
    private function refuse(Request $request, array $input, array $target, string $client, string $explanation, bool $connections = false): Response
    {
        $user = $request->user();
        $nonce = Str::random(64);
        $request->session()->put('api_agent_consent', [
            'version' => (int) $user->credential_version, 'owner' => $user->id, 'input' => $input, 'scopes' => [],
            'resource' => $target['resource'], 'api' => $target['api'], 'policy_hash' => $target['policy_hash'],
            'entry_hash' => AgentAccess::entryHash($target['api'], $target['definition']),
            'refused' => true, 'nonce' => $nonce, 'expires' => now()->addMinutes(10)->timestamp,
        ]);

        return response()->view('oauth.agent-refused', compact('explanation', 'client', 'nonce', 'connections'), 403, self::PRIVATE_HEADERS);
    }

    /** The consent screen for what may be allowed, or the page that says why nothing can be. */
    private function present(Request $request, array $pending, array $target, EligibilityDecision $decision, string $client): Response
    {
        $api = $target['definition'];
        $application = RegisteredApplication::where('key', $api['application'])->value('name');
        if (! $decision->answered) {
            return response()->view('oauth.agent-unavailable', ['application' => $application, 'client' => $client],
                503, [...self::PRIVATE_HEADERS, 'Retry-After' => '60']);
        }

        // Only the nonce returns through the browser. Bind the exact displayed request to this session.
        $nonce = Str::random(64);
        $request->session()->put('api_agent_consent', [...$pending, 'refused' => $decision->refused(), 'nonce' => $nonce, 'expires' => now()->addMinutes(10)->timestamp]);
        if ($decision->refused()) {
            return response()->view('oauth.agent-refused', [
                'explanation' => $decision->explanation($application, $api['name']), 'client' => $client, 'nonce' => $nonce,
            ], 403, self::PRIVATE_HEADERS);
        }

        return response()->view('oauth.agent-consent', [
            'api' => $api, 'resource' => $target['resource'], 'nonce' => $nonce,
            'application' => $application, 'withheld' => $decision->withheld() !== [],
            'scopes' => array_map(fn (string $scope) => ['name' => $scope, ...$api['scopes'][$scope]], $decision->scopes),
            'client' => $client, 'redirect' => $pending['input']['redirect_uri'],
            'redirectHost' => (string) parse_url($pending['input']['redirect_uri'], PHP_URL_HOST),
        ], 200, self::PRIVATE_HEADERS);
    }

    public function decide(Request $request, AgentCredentials $oauth, AgentAccess $access, ApplicationEligibility $eligibility, ApiConsents $consents): Response|RedirectResponse
    {
        $pending = $request->session()->pull('api_agent_consent');
        abort_unless($pending && isset($pending['scopes']) && $pending['owner'] === $request->user()->id && $pending['version'] === (int) $request->user()->credential_version
            && $pending['expires'] > now()->timestamp && $pending['nonce'] === $request->post('nonce')
            && in_array($request->post('decision'), ['approve', 'deny'], true), 403);

        $target = $access->target($request, $pending['resource']);
        if (! $target) {
            // The API is off. Nothing was decided: the same approval works again if it returns in time.
            $request->session()->put('api_agent_consent', $pending);
            abort(503, '', ['Retry-After' => '60']);
        }
        abort_unless(AgentAccess::entryHash($target['api'], $target['definition']) === ($pending['entry_hash'] ?? null)
            && ! app(FederationPolicy::class)->websiteOnly($request)
            && $access->eligible($request->user(), $target), 403);
        if ($request->post('decision') !== 'approve') {
            return $this->respond($pending['input'], ['error' => 'access_denied']);
        }
        abort_if($pending['refused'] ?? false, 403);
        // Another person may have connected this registration while the screen was open.
        $client = DB::table('api_agents')->find($pending['input']['client_id']);
        abort_unless($client && ($client->user_id === null || (string) $client->user_id === (string) $request->user()->id), 403);

        // The screen may be ten minutes old, so the application is asked again about what it showed.
        $decision = $eligibility->fresh($request->user(), $target, $pending['scopes']);
        if (! $decision->answered || $decision->withheld()) {
            if (! $decision->answered) {
                // Nothing was decided: the same approval works again once the application answers.
                $request->session()->put('api_agent_consent', $pending);
            }

            return $this->present($request, [...$pending, 'scopes' => $decision->scopes], $target, $decision, $client->name);
        }
        $code = DB::transaction(function () use ($request, $oauth, $consents, $pending, $target, $decision): string {
            // The application may have taken a while to answer. Checked again under the locks exchange() takes, in
            // its order: once another person has bound the registration, no consent may be recorded for it.
            User::whereKey($request->user()->id)->lockForUpdate()->first();
            $client = DB::table('api_agents')->where('id', $pending['input']['client_id'])->lockForUpdate()->first();
            abort_unless($client && ($client->user_id === null || (string) $client->user_id === (string) $request->user()->id), 403);
            $consents->record($request->user(), $client->id, $pending['api'], $target['definition'], $pending['scopes'], $pending['input']['redirect_uri']);

            return $oauth->authorize($request->user(), $pending, $decision);
        }, 3);

        return $this->respond($pending['input'], ['code' => $code]);
    }

    /** Send the browser back to the client with the authorization response. */
    private function respond(array $input, array $params): RedirectResponse
    {
        $params['iss'] = config('auth-manager.issuer');
        $params['state'] = $input['state'] ?? null;
        $uri = $input['redirect_uri'];
        $uri .= (str_contains($uri, '?') ? '&' : '?').http_build_query($params, '', '&', PHP_QUERY_RFC3986);

        return redirect()->away($uri, 303, self::PRIVATE_HEADERS);
    }

    public function token(Request $request, AgentCredentials $oauth): JsonResponse
    {
        if (! $this->form($request)) {
            return $this->error('invalid_request');
        }
        if ($error = $this->targetError($request)) {
            return $error;
        }

        $rules = match ($request->post('grant_type')) {
            'authorization_code' => [
                'code' => ['required', 'string', 'size:64'],
                'code_verifier' => ['required', 'string', 'regex:/\A[A-Za-z0-9._~-]{43,128}\z/'],
                'redirect_uri' => ['required', 'string', 'max:2048'],
            ],
            'refresh_token' => ['refresh_token' => ['required', 'string', 'size:74']],
            default => null,
        };
        if ($rules === null) {
            return $this->error('unsupported_grant_type');
        }

        $validator = Validator::make($request->post(), [
            'grant_type' => ['required', 'string'], 'client_id' => ['required', 'uuid'], ...$rules,
        ]);
        if ($validator->fails()) {
            return $this->error('invalid_request');
        }

        $scopes = null;
        if ($request->has('scope')) {
            $scopes = is_string($request->post('scope')) ? array_values(array_unique(preg_split('/ +/', trim($request->post('scope'))))) : [''];
            sort($scopes);
        }
        $tokens = $oauth->exchange($request, $validator->validated(), $scopes);
        if (is_string($tokens)) {
            return $this->error($tokens);
        }

        return $tokens ? response()->json($tokens, 200, self::PRIVATE_HEADERS) : $this->error('invalid_grant');
    }

    public function revoke(Request $request): Response|JsonResponse
    {
        if (! $this->form($request) || ! Str::isUuid($request->post('client_id'))
            || ! is_string($request->post('token'))) {
            return $this->error('invalid_request');
        }

        $digest = hash('sha256', $request->post('token'));
        ApiGrant::where('client_id', $request->post('client_id'))
            ->where(fn ($query) => $query->where('access_hash', $digest)->orWhere('refresh_hash', $digest))->delete();

        return response('', 200, self::PRIVATE_HEADERS);
    }

    public function connections(Request $request): Response
    {
        $user = $request->user()->id;
        $apis = config('auth-manager.api_catalog.apis');
        $consented = ApiConsent::where('api_consents.user_id', $user)->whereNull('revoked_at')
            ->join('api_agents as clients', 'clients.id', '=', 'api_consents.client_id')
            ->orderBy('clients.name')->orderBy('api')
            ->get(['api_consents.id', 'api_consents.client_id', 'clients.name', 'api', 'scopes', 'first_granted_at', 'last_used_at']);

        return response()->view('oauth.agent-connections', [
            'personalTokens' => PersonalTokens::offered(),
            'unused' => DB::table('api_agents')->where('user_id', $user)
                ->whereNotIn('id', ApiGrant::select('client_id')->where('expires_at', '>', now()))
                ->whereNotIn('id', ApiConsent::select('client_id')->where('user_id', $user)->whereNull('revoked_at'))
                ->get(['id', 'name']),
            'connections' => $consented->map(fn (ApiConsent $consent) => [
                'id' => $consent->id, 'client' => $consent->getAttribute('name'),
                'api' => $apis[$consent->api]['name'] ?? $consent->api,
                'scopes' => array_map(fn (string $scope) => $apis[$consent->api]['scopes'][$scope]['description'] ?? $scope, $consent->scopes),
                'since' => $consent->first_granted_at, 'used' => $consent->last_used_at,
            ])->groupBy('client'),
            // Grants made before consent records gain one at their next renewal.
            'older' => ApiGrant::where('api_grants.user_id', $user)->whereNull('scopes')->where('expires_at', '>', now())
                ->join('api_agents as clients', 'clients.id', '=', 'api_grants.client_id')
                ->whereNotExists(fn ($query) => $query->from('api_consents')->whereColumn('api_consents.client_id', 'api_grants.client_id')
                    ->whereColumn('api_consents.user_id', 'api_grants.user_id')->whereColumn('api_consents.api', 'api_grants.api'))
                ->get(['api_grants.id', 'clients.name', 'resource']),
        ], 200, self::PRIVATE_HEADERS);
    }

    /** Disconnect one client from one API: the consent, and every grant made under it. */
    public function disconnect(Request $request, ApiConsents $consents, string $id): RedirectResponse
    {
        $user = $request->user();
        $subject = ApiConsent::whereKey($id)->where('user_id', $user->id)->first(['client_id', 'api'])
            ?? ApiGrant::whereKey($id)->where('user_id', $user->id)->first(['client_id', 'api']);
        if ($subject) {
            $consents->revoke($user, $subject->client_id, $subject->api, $request);
            // Disconnecting a registration's last API removes it, so its next refresh gets invalid_client.
            $consents->removeUnused($user, $subject->client_id);
        }

        return redirect()->to(Mount::path('/oauth/agents/connections'), 303);
    }

    public function forget(Request $request, string $id): RedirectResponse
    {
        DB::table('api_agents')->where('user_id', $request->user()->id)->where('id', $id)
            ->whereNotIn('id', ApiGrant::select('client_id')->where('expires_at', '>', now()))->delete();

        return redirect()->to(Mount::path('/oauth/agents/connections'), 303);
    }

    private function matchesRedirect(string $uri, string $registered): bool
    {
        if (! DynamicClientRegistrationValidator::acceptableRedirectUri($uri, null)) {
            return false;
        }
        foreach (json_decode($registered, true, flags: JSON_THROW_ON_ERROR) as $candidate) {
            if (ClientFingerprint::withoutLoopbackPort($candidate) === ClientFingerprint::withoutLoopbackPort($uri)) {
                return true;
            }
        }

        return false;
    }

    private function form(Request $request): bool
    {
        return ! $request->query() && strlen($request->getContent()) <= 16384
            && $request->getContentTypeFormat() === 'form';
    }

    private function targetError(Request $request): ?JsonResponse
    {
        return OAuthResourceIndicator::repeatsResource($request) ? $this->error('invalid_target') : null;
    }

    private function error(string $error): JsonResponse
    {
        return response()->json(compact('error'), 400, self::PRIVATE_HEADERS);
    }
}
