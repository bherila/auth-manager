<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Contracts\LocalCredentialPolicy;
use BWH\Auth\Models\PasskeyCredential;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\ApplicationSignInReturn;
use Illuminate\Http\Request;

/**
 * The page that offers a first passkey to someone who has just recovered a forgotten password, on
 * their way back to the application they came from (docs/account-security.md, "After a forgotten
 * password").
 *
 * It decides only whether to show the page. The passkey routes keep every check of their own, so an
 * offer never allows an enrollment that account settings would refuse.
 */
final readonly class PasskeyOffer
{
    public const string SESSION_KEY = 'auth_manager_passkey_offer';

    public function __construct(private LocalCredentialPolicy $localCredentials, private ApplicationSignInReturn $returns) {}

    /** Keep where this person is going, for the page and for its way out. */
    public function start(Request $request, User $user, ?string $clientId): void
    {
        $request->session()->put(self::SESSION_KEY, ['user_id' => (string) $user->getKey(), 'client_id' => $clientId]);
    }

    /** Whether to show the page: it was started for this person, who has no passkey and could add one now. */
    public function open(Request $request, User $user): bool
    {
        $context = $this->context($request, $user);

        return $context !== null && ! ($context['shown'] ?? false)
            && ! $user->isTestLogin()
            && $this->localCredentials->mayUseLocalCredentials($user, $request)
            && RequireRecentPasskeyAuthentication::hasRecentLocalAuthentication($request)
            && ! PasskeyCredential::query()->where('user_id', $user->getKey())->exists();
    }

    /** Keep the return destination if the person comes back after skipping the offer. */
    public function markShown(Request $request): void
    {
        $request->session()->put(self::SESSION_KEY.'.shown', true);
    }

    public function application(Request $request, User $user): ?RegisteredApplication
    {
        return $this->returns->application($this->context($request, $user)['client_id'] ?? null);
    }

    /** Where the person was going: the application, through the return that rechecks it, or this provider's home. */
    public function destination(Request $request, User $user): string
    {
        return $this->application($request, $user) === null
            ? route('auth-manager.home')
            : route('auth-manager.sign-in-return', ['client_id' => $this->context($request, $user)['client_id'] ?? null]);
    }

    /** @return array{user_id: string, client_id: string|null, shown?: bool}|null */
    private function context(Request $request, User $user): ?array
    {
        $context = $request->session()->get(self::SESSION_KEY);

        return is_array($context) && ($context['user_id'] ?? null) === (string) $user->getKey() ? $context : null;
    }
}
