<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\Auth\OAuth\Server\DynamicClientRegistrationValidator;
use BWH\Auth\OAuth\Server\InvalidClientMetadata;
use BWH\Auth\OAuth\Server\OAuthResourceIndicator;
use BWH\AuthManager\Models\ApiGrant;
use BWH\AuthManager\Services\ApiAuthorization\AgentAccess;
use BWH\AuthManager\Services\ApiAuthorization\AgentCredentials;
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
            'scopes_supported' => ['mcp:use'],
        ], 200, ['Cache-Control' => 'public, max-age=300']);
    }

    public function register(Request $request, DynamicClientRegistrationValidator $validator): JsonResponse
    {
        $scopes = ['mcp:use'];
        try {
            $client = $validator->validate($request, $scopes);
        } catch (InvalidClientMetadata $e) {
            return response()->json(['error' => 'invalid_client_metadata', 'error_description' => $e->getMessage()], 400, self::PRIVATE_HEADERS);
        }
        if ($client->scopes !== $scopes) {
            return $this->error('invalid_scope');
        }

        foreach ($client->redirectUris as $redirect) {
            if (str_contains($redirect, '*') || (str_starts_with(strtolower($redirect), 'http:') && strtolower((string) parse_url($redirect, PHP_URL_HOST)) === 'localhost')) {
                return $this->error('invalid_redirect_uri');
            }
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
                'created_at' => now(), 'updated_at' => now(),
            ]);
        } finally {
            $lock->release();
        }

        return response()->json($client->responseMetadata($id, now()->timestamp), 201, self::PRIVATE_HEADERS);
    }

    public function authorize(Request $request, AgentAccess $access): Response|JsonResponse|RedirectResponse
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
        $input = $validator->validated();
        $client = DB::table('api_agents')->find($input['client_id']);
        if (! $client || $client->id !== $input['client_id']
            || ! $this->matchesRedirect($input['redirect_uri'], $client->redirect_uris)) {
            return $this->error('invalid_request');
        }

        $user = $request->user();
        abort_if(app(FederationPolicy::class)->websiteOnly($request) || ! $access->eligible($user, $target)
            || ($client->user_id !== null && (string) $client->user_id !== (string) $user->id), 403);
        if (! $client->user_id && DB::table('api_agents')->where('user_id', $user->id)->count() >= 25) {
            return redirect()->to(Mount::path('/oauth/agents/connections'))->with('limit', true);
        }
        $authentication = AuthenticationContext::for($request, $user);
        if (! $authentication) {
            abort_if($request->query('prompt') === 'login', 403);

            return redirect()->to($request->fullUrlWithQuery(['prompt' => 'login']));
        }
        unset($authentication['presentation']);
        // Only the nonce returns through the browser. Bind the exact displayed request to this session.
        $nonce = Str::random(64);
        $request->session()->put('api_agent_consent', [
            'version' => (int) $user->credential_version,
            'nonce' => $nonce, 'owner' => $request->user()->id, 'input' => $input,
            'authentication' => $authentication,
            'resource' => $target['resource'], 'api' => $target['api'], 'policy_hash' => $target['policy_hash'],
            'expires' => now()->addMinutes(10)->timestamp,
        ]);

        return response()->view('oauth.agent-consent', [
            'api' => $target['definition'], 'resource' => $target['resource'],
            'client' => $client->name, 'redirect' => $input['redirect_uri'], 'nonce' => $nonce,
        ], 200, self::PRIVATE_HEADERS);
    }

    public function decide(Request $request, AgentCredentials $oauth, AgentAccess $access): RedirectResponse
    {
        $pending = $request->session()->pull('api_agent_consent');
        abort_unless($pending && $pending['owner'] === $request->user()->id && $pending['version'] === (int) $request->user()->credential_version
            && $pending['expires'] > now()->timestamp && $pending['nonce'] === $request->post('nonce')
            && in_array($request->post('decision'), ['approve', 'deny'], true), 403);

        $target = $access->target($request, $pending['resource']);
        abort_unless($target && $target['policy_hash'] === $pending['policy_hash']
            && ! app(FederationPolicy::class)->websiteOnly($request)
            && $access->eligible($request->user(), $target), 403);
        $input = $pending['input'];
        $params = $request->post('decision') === 'approve'
            ? ['code' => $oauth->authorize($request->user(), $pending)]
            : ['error' => 'access_denied'];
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

        $tokens = $oauth->exchange($request, $validator->validated());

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
        return response()->view('oauth.agent-connections', [
            'unused' => DB::table('api_agents')->where('user_id', $request->user()->id)
                ->whereNotIn('id', ApiGrant::select('client_id')->where('expires_at', '>', now()))->get(['id', 'name']),
            'connections' => ApiGrant::where('api_grants.user_id', $request->user()->id)
                ->join('api_agents as clients', 'clients.id', '=', 'api_grants.client_id')
                ->where('expires_at', '>', now())->latest('api_grants.created_at')
                ->get(['api_grants.id', 'clients.name', 'resource', 'redirect_uri', 'api_grants.created_at']),
        ], 200, self::PRIVATE_HEADERS);
    }

    public function disconnect(Request $request, string $id): RedirectResponse
    {
        ApiGrant::whereKey($id)->where('user_id', $request->user()->id)->delete();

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
        $normalize = static fn (string $url) => preg_replace('~\Ahttp://(127\.0\.0\.1|\[::1\]):\d+(?=[/?]|\z)~', 'http://$1', $url);
        foreach (json_decode($registered, true, flags: JSON_THROW_ON_ERROR) as $candidate) {
            if ($normalize($candidate) === $normalize($uri)) {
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
        if (OAuthResourceIndicator::repeatsResource($request)) {
            return $this->error('invalid_target');
        }
        if ($request->has('scope') && $request->input('scope') !== 'mcp:use') {
            return $this->error('invalid_scope');
        }

        return null;
    }

    private function error(string $error): JsonResponse
    {
        return response()->json(compact('error'), 400, self::PRIVATE_HEADERS);
    }
}
