<?php

namespace BWH\AuthManager\Providers;

use BWH\Auth\Contracts\LocalCredentialPolicy;
use BWH\Auth\Events\AuthMailSent;
use BWH\Auth\Events\PasskeyLoginSucceeded;
use BWH\Auth\Events\PasskeyRegistered;
use BWH\Auth\Events\TwoFactorLoginSucceeded;
use BWH\Auth\OAuth\AuthenticationRequirement;
use BWH\Auth\OAuth\Server\ResourceAccessToken;
use BWH\AuthManager\Auth\EmailKeyUserProvider;
use BWH\AuthManager\Http\Controllers\LoginController;
use BWH\AuthManager\Http\Controllers\OAuthAuthorizationController;
use BWH\AuthManager\Http\Middleware\ApplicationAccessResponse;
use BWH\AuthManager\Http\Middleware\EnsureCredentialVersion;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Listeners\LockDownReportedAccount;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\SignInRule;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\OAuth\ApplicationInvitationScopeRepository;
use BWH\AuthManager\OAuth\GrantAwareAccessTokenRepository;
use BWH\AuthManager\OAuth\GrantAwareAuthCodeRepository;
use BWH\AuthManager\OAuth\GrantAwareRefreshTokenRepository;
use BWH\AuthManager\Services\AccessLists\InviteCodes;
use BWH\AuthManager\Services\AuthenticationContext;
use BWH\AuthManager\Services\EmailProof;
use BWH\AuthManager\Services\Federation\FederatedCredentials;
use BWH\AuthManager\Services\Federation\FederationPolicy;
use BWH\AuthManager\Services\Impersonation\ImpersonationTokenContext;
use BWH\AuthManager\Services\Mail\RecordAuthMailSent;
use BWH\AuthManager\Services\Mail\SendPasskeyAddedNotice;
use BWH\AuthManager\Services\OAuthAuthenticationContextCarrier;
use BWH\AuthManager\Services\OAuthCredentialGenerationContext;
use BWH\AuthManager\Services\PasswordChangeProof;
use BWH\AuthManager\Services\TrustedDevices;
use BWH\AuthManager\Services\TypedCodeBudget;
use BWH\AuthManager\Support\ApplicationInvitationKeys;
use BWH\AuthManager\Support\ApplicationInvitations;
use BWH\AuthManager\Support\DelegatedAccessApplications;
use BWH\AuthManager\Support\DelegatedAccessKeys;
use BWH\AuthManager\Support\Locales;
use BWH\AuthManager\Support\Mount;
use BWH\AuthManager\Support\OAuthConsentPage;
use Illuminate\Auth\Events\Login;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\View\View as ViewContract;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\View;
use Illuminate\Support\ServiceProvider;
use Laravel\Passport\Bridge\AccessTokenRepository;
use Laravel\Passport\Bridge\AuthCodeRepository;
use Laravel\Passport\Bridge\RefreshTokenRepository;
use Laravel\Passport\Bridge\ScopeRepository;
use Laravel\Passport\Passport;
use Laravel\Passport\Scope;
use RuntimeException;
use Symfony\Component\Mailer\Bridge\Brevo\Transport\BrevoTransportFactory;
use Symfony\Component\Mailer\Transport\Dsn;
use Symfony\Component\Mailer\Transport\TransportInterface;

class AppServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        // Passport's own routes are replaced by routes/oauth.php, which wraps the
        // authorization endpoints in the session and audit middleware this service
        // requires. Registering both would expose an unguarded second path.
        Passport::ignoreRoutes();
        $this->app->extend(LocalCredentialPolicy::class, static fn (LocalCredentialPolicy $base) => new FederatedCredentials($base));

        $this->app->bind(AuthCodeRepository::class, GrantAwareAuthCodeRepository::class);
        $this->app->bind(AccessTokenRepository::class, GrantAwareAccessTokenRepository::class);
        $this->app->bind(RefreshTokenRepository::class, GrantAwareRefreshTokenRepository::class);
        $this->app->bind(ScopeRepository::class, ApplicationInvitationScopeRepository::class);
        $this->app->scoped(OAuthCredentialGenerationContext::class);
        $this->app->scoped(OAuthAuthenticationContextCarrier::class);
        $this->app->scoped(ImpersonationTokenContext::class);
        // Passport gives its own authorization controller the session guard; ours extends it.
        $this->app->when(OAuthAuthorizationController::class)
            ->needs(StatefulGuard::class)
            ->give(static fn () => Auth::guard(config('passport.guard', null)));
        // Resolved and, when malformed, reported once per request.
        $this->app->scoped(DelegatedAccessApplications::class);
        $this->app->scoped(DelegatedAccessKeys::class);
        $this->app->scoped(ApplicationInvitationKeys::class);
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
        // Accounts are found by address the way the directory keeps addresses unique.
        Auth::provider(EmailKeyUserProvider::DRIVER, static fn ($app, array $config): EmailKeyUserProvider => new EmailKeyUserProvider($app['hash'], $config['model']));
        // A coarse per-address bound; the per-credential budget is applied after authentication.
        RateLimiter::for('auth-manager.api-introspection', static fn (Request $request): Limit => Limit::perMinute(6000)->by('api-introspection-ip:'.$request->ip()));
        RateLimiter::for('auth-manager.registration-ip', static fn (Request $request): Limit => Limit::perMinute(30)->by('registration-ip:'.$request->ip()));
        RateLimiter::for('auth-manager.email-code', static function (Request $request): array {
            $blocked = static fn (Request $request, array $headers) => response()->json([
                'success' => false,
                // English: login-errors.ts reads these answers and shows its own translated sentence.
                'message' => 'Too many sign-in code requests. Please try again later.',
            ], 429, $headers);
            $input = $request->input('email');
            $email = hash('sha256', mb_strtolower(trim(is_string($input) ? $input : '')));

            // The per-address budget is what an attacker uses to lock a specific person out of
            // recovery, so it allows a few honest retries; Cloudflare's per-IP edge rule and the
            // per-IP budget below (real client IPs via trusted proxies) absorb volume.
            return [
                Limit::perMinute(10)->by('email-code-ip:'.$request->ip())->response($blocked),
                Limit::perMinutes(5, 3)->by('email-code-address:'.$email)->response($blocked),
            ];
        });

        // The email-first sign-in step (docs/federation.md). Submitting any address at a routed domain
        // reveals the rule, so this is the documented limit on that discovery: per address and per
        // IP, the same answer whether or not an account exists.
        RateLimiter::for('auth-manager.login-route', static function (Request $request): array {
            $blocked = static fn (Request $request, array $headers) => redirect()->route('auth-manager.login')
                ->withErrors(['email' => __('Too many sign-in attempts. Please try again in a minute.')])
                ->withHeaders($headers);
            $input = $request->input('email');
            $email = hash('sha256', mb_strtolower(trim(is_string($input) ? $input : '')));

            return [
                Limit::perMinute(20)->by('login-route-ip:'.$request->ip())->response($blocked),
                Limit::perMinute(5)->by('login-route-address:'.$email)->response($blocked),
            ];
        });

        // The sign-in form's route-as-you-type lookup: one per typing pause, so a little more than
        // submitting, and the same per-domain answer for every address (FederatedSignInController::lookup).
        RateLimiter::for('auth-manager.login-lookup', static function (Request $request): array {
            $input = $request->input('email');
            $domain = hash('sha256', mb_strtolower(trim((string) strrchr(is_string($input) ? $input : '', '@'))));

            return [
                Limit::perMinute(30)->by('login-lookup-ip:'.$request->ip()),
                Limit::perMinute(10)->by('login-lookup-domain:'.$request->ip().':'.$domain),
            ];
        });

        $address = static function (Request $request): string {
            $input = $request->input('email');

            return hash('sha256', mb_strtolower(trim(is_string($input) ? $input : '')));
        };

        // Password sign-in, on top of the lockout the controller applies to an address and IP
        // together (5 wrong passwords in 15 minutes). Per IP, 20 a minute, as submitting an address
        // allows. Per address, 30 wrong passwords in 5 minutes from everywhere: a correct password and
        // a request the lockout already refused do not count, so one IP adds at most 5 and cannot use
        // the budget up alone. It clears within 5 minutes, and passkeys, emailed codes and resets are
        // never affected.
        RateLimiter::for('auth-manager.password-login', static function (Request $request) use ($address): array {
            $blocked = static fn (Request $request, array $headers) => back(fallback: route('auth-manager.login'))
                ->withErrors(['email' => trans_choice('Too many sign-in attempts. Please try again in :count second.|Too many sign-in attempts. Please try again in :count seconds.', (int) $headers['Retry-After'])])
                ->withInput($request->only('email', 'remember'))
                ->withHeaders($headers);

            return [
                Limit::perMinute(20)->by('password-login-ip:'.$request->ip())->response($blocked),
                Limit::perMinutes(5, 30)->by('password-login-address:'.$address($request))
                    ->after(static fn (): bool => $request->attributes->getBoolean(LoginController::PASSWORD_REJECTED))
                    ->response($blocked),
            ];
        });

        // Default budgets for signed-in administration, per person: writes only, so reading and
        // browsing the directory spend nothing. Saving in the directory sends one request per
        // staged change, so the first leaves room for a large batch.
        $person = static fn (Request $request): string => (string) ($request->user()?->getAuthIdentifier() ?? $request->ip());
        RateLimiter::for('auth-manager.admin-writes', static fn (Request $request): Limit => $request->isMethodSafe()
            ? Limit::none()
            : Limit::perMinute(300)->by('admin-writes:'.$person($request)));
        // An application's access pages: plain forms, answered on the page they came from.
        RateLimiter::for('auth-manager.sign-in-preview', static fn (Request $request): Limit => Limit::perMinute(15)->by('sign-in-preview:'.$person($request)));
        RateLimiter::for('auth-manager.access-writes', static fn (Request $request): Limit => $request->isMethodSafe()
            ? Limit::none()
            : Limit::perMinute(120)->by('access-writes:'.$person($request))->response(
                static fn (Request $request, array $headers) => ApplicationAccessResponse::refused($request, __('Too many requests in a short time, so nothing was changed. Wait a minute, then try again.'))->withHeaders($headers),
            ));

        // Self-service password reset. The address budgets apply whether or not an account
        // exists, so being throttled reveals nothing about the address.
        $resetBlocked = static fn (Request $request, array $headers) => back()
            ->withErrors(['email' => __('Too many password reset attempts. Please try again later.')])
            ->withHeaders($headers);
        RateLimiter::for('auth-manager.password-reset-request', static fn (Request $request): array => [
            Limit::perMinute(10)->by('password-reset-request-ip:'.$request->ip())->response($resetBlocked),
            Limit::perMinutes(5, 3)->by('password-reset-request-address:'.$address($request))->response($resetBlocked),
        ]);
        RateLimiter::for('auth-manager.password-reset', static fn (Request $request): array => [
            Limit::perMinute(10)->by('password-reset-ip:'.$request->ip())->response($resetBlocked),
            Limit::perMinutes(5, 10)->by('password-reset-address:'.$address($request))->response($resetBlocked),
        ]);

        // Brevo's API transport (Symfony bridge), so MAIL_MAILER=brevo or =hybrid works. An unset
        // DSN fails when the mailer is built, `hybrid` included, rather than silently degrading.
        // Standalone only: embedded, the provider sends through the host's mailers.
        if (! Mount::embedded()) {
            $this->app['mail.manager']->extend('brevo', function (array $config): TransportInterface {
                $dsn = (string) $this->app->make('config')->get('services.brevo.dsn');
                if ($dsn === '') {
                    throw new RuntimeException('MAILER_DSN is not set; the brevo mailer cannot be built.');
                }

                return (new BrevoTransportFactory)->create(Dsn::fromString($dsn));
            });
        }

        // Reconciliation: a coarse per-IP budget before client authentication. The per-client
        // budgets are enforced by AuthenticateReconciliationClient once the client is known.
        RateLimiter::for('auth-manager.reconciliation-ip', static fn (Request $request): Limit => Limit::perMinute((int) config('auth-manager.reconciliation.per_ip_per_minute', 600))
            ->by('reconciliation-ip:'.$request->ip()));

        // Another instance asking to connect (docs/federation.md): each request waits in the cache, so
        // there is a limit for everyone together as well.
        RateLimiter::for('auth-manager.federation-connections', static fn (Request $request): array => [
            Limit::perMinute(10)->by('federation-connections-ip:'.$request->ip()),
            Limit::perMinute(30)->by('federation-connections-all'),
        ]);

        // Invitation links, per client IP: opening one, accepting one, signing in or out from one.
        // Their tokens cannot be guessed, and guests arriving together may share one address.
        RateLimiter::for('auth-manager.invitations', static fn (Request $request): Limit => Limit::perMinute(120)->by('invitations:'.$request->ip()));

        // Entering an invite code, per client IP: a chosen code may be short, so guesses are scarce.
        // A live link's code cannot be guessed, and a room of guests may share one address, so links
        // have a wider budget there and one of their own per link, since each try can send an email.
        RateLimiter::for('auth-manager.invite-codes', static function (Request $request): array {
            $code = $request->input('code');
            $link = is_string($code) ? app(InviteCodes::class)->link($code) : null;
            if ($link !== null && $link->unavailable() === null) {
                return [
                    Limit::perHour((int) config('auth-manager.invite_codes.links_per_ip_per_hour', 300))->by('invite-links-hour:'.$request->ip()),
                    Limit::perDay($link->triesPerDay())->by('invite-link-day:'.$link->id),
                ];
            }

            return [
                Limit::perMinute(5)->by('invite-codes-minute:'.$request->ip()),
                Limit::perHour((int) config('auth-manager.invite_codes.per_ip_per_hour', 20))->by('invite-codes-hour:'.$request->ip()),
            ];
        });

        // Asking for a sign-up link, per client IP: each one sends an email.
        RateLimiter::for('auth-manager.sign-up', static fn (Request $request): array => [
            Limit::perMinute(5)->by('sign-up-minute:'.$request->ip()),
            Limit::perHour((int) config('auth-manager.sign_up.per_ip_per_hour', 20))->by('sign-up-hour:'.$request->ip()),
        ]);

        Event::listen(Login::class, static function (Login $event): void {
            if ($event->user instanceof User && request()->hasSession()) {
                request()->session()->forget(FederationPolicy::SESSION);
                request()->session()->put(
                    EnsureCredentialVersion::SESSION_KEY,
                    (int) $event->user->credential_version,
                );
                // This browser's choice stays, on a shared computer too, and the account's fills in where
                // there is none. The account takes a browser's only while it has none of its own, or
                // from a host this is mounted in, which is where the choice is made.
                $chosen = Locales::match(request()->cookie(Locales::COOKIE));
                $preferred = $event->user->preferredLocale();
                if ($chosen === null) {
                    if ($preferred !== null && ! Mount::embedded()) {
                        Locales::remember($preferred);
                    }
                } elseif ($preferred === null || Mount::embedded()) {
                    $event->user->rememberLocale($chosen);
                }
            }
        });

        // The shared sign-in library's own mail (sign-in codes), recorded for delivery feedback.
        Event::listen(AuthMailSent::class, RecordAuthMailSent::class);

        // The owner hears of every new passkey, whichever page added it (docs/account-security.md).
        Event::listen(PasskeyRegistered::class, SendPasskeyAddedNotice::class);

        // "This wasn't me" on an emailed code signs the account out everywhere
        // (docs/account-security.md). Named as a string: older library versions never dispatch it.
        Event::listen('BWH\\Auth\\Events\\TwoFactorReportedSuspicious', LockDownReportedAccount::class);

        // Only presenting a credential records how the person authenticated. Login events
        // don't, because restoring a remember-me cookie fires them too.
        Event::listen(PasskeyLoginSucceeded::class, static function (PasskeyLoginSucceeded $event): void {
            if ($event->user instanceof User && request()->hasSession()) {
                AuthenticationContext::recordPasskey(request(), $event->user, $event->credential, $event->userVerified);
                if ($event->userVerified) {
                    app(PasswordChangeProof::class)->record(request(), $event->user, 'passkey', $event->credential->getKey());
                }
                app(FederationPolicy::class)->signedInLocally(request(), $event->user, SignInRule::FALLBACK_PASSKEY, $event->userVerified);
            }
            // Last, and never able to interrupt: the evidence of this sign-in is already recorded.
            if ($event->user instanceof User) {
                app(TypedCodeBudget::class)->restore($event->user);
            }
        });
        Event::listen(TwoFactorLoginSucceeded::class, static function (TwoFactorLoginSucceeded $event): void {
            if (! $event->user instanceof User) {
                return;
            }
            // Runs last, and can never interrupt: by then the evidence of this sign-in is recorded.
            $allowance = static fn () => app(TypedCodeBudget::class)->restore($event->user);
            if (! request()->hasSession()) {
                $allowance();

                return;
            }

            app(FederationPolicy::class)->signedInLocally(request(), $event->user, SignInRule::FALLBACK_EMAIL_CODE);
            $afterPassword = request()->session()->get(LoginController::PASSWORD_CHALLENGE_SESSION_KEY.'.token') === (string) $event->attempt->getAttribute('token');
            // After a reset, the link and the code both came from the mailbox: one factor, not two.
            $twoFactors = $afterPassword && request()->session()->get(LoginController::PASSWORD_CHALLENGE_SESSION_KEY.'.recovery') !== true;
            AuthenticationContext::record(
                request(),
                $event->user,
                $twoFactors ? ['pwd', 'otp', 'mfa'] : ['otp'],
                $twoFactors ? AuthenticationRequirement::ACR_MFA : AuthenticationRequirement::ACR_SINGLE,
            );
            // The emailed link finishes with a redirect, not the JSON response the passkey
            // middleware recognizes, so the account-bound sign-in proof (the recent sign-in a
            // provider administrator's authority change asks for) is recorded here for both,
            // at the credential's own time. It is not a password or passkey confirmation.
            $context = AuthenticationContext::for(request(), $event->user);
            if ($context !== null) {
                RequireRecentPasskeyAuthentication::recordCredentialVerificationAt(request(), $event->user, $context['auth_time']);
            }

            // The stored destination and conditional write both have to name
            // the current address. Legacy attempts supply no such evidence. A synthetic
            // inbox is a test fixture and cannot establish ownership of an address.
            if (! $event->user->isTestLogin() && $event->attempt->wasMailedTo((string) $event->user->email)) {
                app(EmailProof::class)->proveCurrentAddress($event->user);
                if (config('auth-manager.sign_in.code_only')) {
                    app(PasswordChangeProof::class)->record(request(), $event->user, 'email_code');
                }
            }

            // Only this session's own password challenge confirms a browser: a code alone never does.
            if ($afterPassword && TrustedDevices::enabled() && request()->boolean('trust_device')) {
                app(TrustedDevices::class)->trust(request(), $event->user);
            }
            $allowance();
        });

        // Keys live under the private storage root, which the deploy excludes from its
        // --delete transfer so they survive every release. Passport's default location is
        // inside the transferred tree and would be wiped on the next deploy. Embedded, they
        // are the provider's own, apart from anything the host keeps there.
        Passport::loadKeysFrom(Mount::embedded()
            ? (string) config('auth-manager-embedded.keys_path')
            : storage_path('app/private/oauth'));
        // auth-laravel does this when the application's own oauth_server flag is on; embedded,
        // that flag is the host's, so the provider sets it from its own profile.
        if (config('auth-manager.oauth_server')) {
            Passport::useAccessTokenEntity(ResourceAccessToken::class);
        }

        Passport::useClientModel(PassportClient::class);
        Passport::authorizationView(config('auth-manager.oauth_server')
            ? 'bherila-auth::oauth.authorize'
            : 'oauth.authorize');
        // The consent page shows each scope's description in the reader's language.
        View::composer(['bherila-auth::oauth.authorize', 'oauth.authorize'], static function (ViewContract $view): void {
            $view->with('scopes', $scopes = array_map(
                static fn (Scope $scope): Scope => new Scope($scope->id, __($scope->description)),
                [...$view->getData()['scopes'] ?? []],
            ));
            // The provider's own page says what was asked for and where the browser goes next.
            if ($view->name() === 'oauth.authorize') {
                $view->with('consentPage', app(OAuthConsentPage::class)->describe(request(), $view->getData()['client'] ?? null, array_values($scopes)));
            }
        });
        // The admission invitation scope is Passport's only: it is not in the profile's catalog, so
        // it is never advertised, offered to a person or registered by a dynamic client, and
        // ApplicationInvitationScopeRepository keeps it to client credentials tokens.
        Passport::tokensCan([
            ...(array) config('auth-manager.scopes', []),
            /* @i18n */ ApplicationInvitations::SCOPE => 'Request admission invitations to this application',
        ]);
        Passport::tokensExpireIn(now()->addMinutes(5));
        Passport::refreshTokensExpireIn(now()->addDay());
    }
}
