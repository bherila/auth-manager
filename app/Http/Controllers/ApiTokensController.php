<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\ApiPersonalToken;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApiAuthorization\PersonalTokens;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Support\Mount;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Validator;
use InvalidArgumentException;

/** A person's personal API tokens (docs/api-authorization.md, section 5). */
final class ApiTokensController
{
    /** Creating a long-lived secret needs a sign-in within this many seconds. */
    public const RECENT_SIGN_IN = 900;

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
            return redirect()->to(Mount::path('/settings/api-tokens').'?max_age='.self::RECENT_SIGN_IN, 303);
        }
        $validator = Validator::make($request->post(), [
            'name' => ['required', 'string', 'max:100'],
            'api' => ['required', 'string', 'max:64'],
            'scopes' => ['required', 'array', 'min:1', 'max:512'],
            'scopes.*' => ['string', 'max:128'],
            'lifetime' => ['required', 'string', 'max:16'],
        ]);
        if ($validator->fails() || app(FederationPolicy::class)->websiteOnly($request)) {
            return $this->page($request, $tokens, error: 'Enter a name and choose an API, at least one scope and a lifetime.', status: 422);
        }
        $input = $validator->validated();
        try {
            $created = $tokens->create($user, $input['api'], trim($input['name']), $input['scopes'], $input['lifetime']);
        } catch (InvalidArgumentException $refused) {
            return $this->page($request, $tokens, error: $refused->getMessage(), status: 422);
        }

        // Shown once, in this response only: never flashed to the session.
        return $this->page($request, $tokens, secret: $created['token'], status: 201);
    }

    public function destroy(Request $request, string $id): RedirectResponse
    {
        ApiPersonalToken::whereKey($id)->where('user_id', $request->user()->id)->delete();

        return redirect()->to(Mount::path('/settings/api-tokens'), 303);
    }

    private function page(Request $request, PersonalTokens $tokens, ?string $secret = null, ?string $error = null, int $status = 200): Response
    {
        $user = $request->user();

        return response()->view('settings.api-tokens', [
            'apis' => $tokens->available($user),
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

        return $context !== null && $context['auth_time'] >= now()->timestamp - self::RECENT_SIGN_IN;
    }
}
