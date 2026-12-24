<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\ApiPersonalToken;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\PersonalTokens;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\MinimumSignIn;
use BWH\AuthManager\Support\FreshSignIn;
use BWH\AuthManager\Support\Mount;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Validator;
use InvalidArgumentException;

/** A person's personal API tokens (docs/api-authorization.md, section 5). */
final class ApiTokensController
{
    private const HEADERS = [
        'Cache-Control' => 'private, no-store',
        'Pragma' => 'no-cache',
        'Referrer-Policy' => 'no-referrer',
        'X-Frame-Options' => 'DENY',
    ];

    public function index(Request $request, PersonalTokens $tokens): Response
    {
        return $this->page($request, $tokens);
    }

    public function store(Request $request, PersonalTokens $tokens): Response|RedirectResponse
    {
        $user = $request->user();
        if (! $this->recent($request, $user)) {
            return redirect()->to(Mount::path('/settings/api-tokens').'?max_age='.FreshSignIn::seconds(), 303);
        }
        // The form namespaces each API's scopes and lifetime, so only the chosen API's are read.
        $input = $request->post();
        $choice = is_string($input['api'] ?? null) ? ($input['choices'][$input['api']] ?? null) : null;
        if (is_array($choice)) {
            $input = [...$input, 'scopes' => $choice['scopes'] ?? null, 'lifetime' => $choice['lifetime'] ?? null];
        }
        unset($input['choices']);
        $validator = Validator::make($input, [
            'name' => ['required', 'string', 'max:100'],
            'api' => ['required', 'string', 'max:64'],
            'scopes' => ['required', 'array', 'min:1', 'max:512'],
            'scopes.*' => ['string', 'max:128'],
            'lifetime' => ['required', 'string', 'max:16'],
        ]);
        if ($validator->fails() || app(FederationPolicy::class)->websiteOnly($request)) {
            return $this->page($request, $tokens, error: __('Enter a name and choose an API, at least one scope and a lifetime.'), status: 422);
        }
        $input = $validator->validated();
        try {
            $created = $tokens->create($user, $input['api'], trim($input['name']), $input['scopes'], $input['lifetime'], $request);
        } catch (InvalidArgumentException $refused) {
            return $this->page($request, $tokens, error: $refused->getMessage(), status: 422);
        }

        // Shown once, in this response only: never flashed to the session.
        return $this->page($request, $tokens, secret: $created['token'], status: 201);
    }

    public function destroy(Request $request, PersonalTokens $tokens, string $id): RedirectResponse
    {
        $tokens->revoke($request->user(), $id, $request);

        return redirect()->to(Mount::path('/settings/api-tokens'), 303);
    }

    private function page(Request $request, PersonalTokens $tokens, ?string $secret = null, ?string $error = null, int $status = 200): Response
    {
        $user = $request->user();
        $available = $tokens->available($user, AuthenticationContext::for($request, $user)['acr'] ?? null);

        return response()->view('settings.api-tokens', [
            'names' => array_map(static fn (array $api): string => $api['name'], $available),
            'apis' => array_filter($available, static fn (array $api): bool => $api['needs'] === null),
            'stronger' => array_map(static fn (array $api): array => [
                'name' => $api['name'], 'acr' => MinimumSignIn::LEVELS[$api['needs']],
                'obstacle' => app(MinimumSignIn::class)->obstacle($user, $api['needs']),
            ], array_filter($available, static fn (array $api): bool => $api['needs'] !== null)),
            'tokens' => ApiPersonalToken::where('user_id', $user->id)->where('expires_at', '>', now())
                ->latest()->get(['id', 'name', 'api', 'resource', 'scopes', 'expires_at', 'last_used_at', 'created_at']),
            'recent' => $this->recent($request, $user),
            'secret' => $secret,
            'error' => $error,
            'limit' => PersonalTokens::LIMIT,
        ], $status, self::HEADERS);
    }

    private function recent(Request $request, User $user): bool
    {
        $context = AuthenticationContext::for($request, $user);

        // Creating a long-lived secret needs a sign-in within the instance's fresh window.
        return $context !== null && FreshSignIn::fresh($context['auth_time']);
    }
}
