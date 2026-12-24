<?php

use BWH\Auth\Http\Controllers\OAuthDynamicClientRegistrationController;
use BWH\Auth\Http\Controllers\OAuthMetadataController;
use BWH\Auth\Http\Controllers\OAuthTokenIntrospectionController;
use BWH\Auth\Http\Middleware\AppendOAuthAuthorizationResponseIssuer;
use BWH\Auth\Http\Middleware\EnforceOAuthPkce;
use BWH\Auth\Http\Middleware\EnforceOAuthResourceIndicator;
use BWH\Auth\Http\Middleware\EnsureOAuthServerEnabled;
use BWH\Auth\Http\Middleware\RequireActiveUser;
use BWH\AuthManager\Http\Controllers\AgentOAuthController;
use BWH\AuthManager\Http\Controllers\ApiCatalogController;
use BWH\AuthManager\Http\Controllers\ApiIntrospectionController;
use BWH\AuthManager\Http\Controllers\ApiKeysController;
use BWH\AuthManager\Http\Controllers\ApiTokensController;
use BWH\AuthManager\Http\Controllers\EndSessionController;
use BWH\AuthManager\Http\Controllers\OAuthAuthorizationController;
use BWH\AuthManager\Http\Middleware\AuditOAuthAuthorization;
use BWH\AuthManager\Http\Middleware\EnforceAuthenticationRequest;
use BWH\AuthManager\Http\Middleware\EnsureOAuthSessionIsFullyAuthenticated;
use BWH\AuthManager\Http\Middleware\IdentityResponseIssuer;
use BWH\AuthManager\Http\Middleware\PreserveOAuthConsent;
use BWH\AuthManager\Http\Middleware\RequireOAuthClientGrant;
use BWH\AuthManager\Services\ApiAuthorization\AgentAccess;
use BWH\AuthManager\Support\Mount;
use Illuminate\Support\Facades\Route;
use Laravel\Passport\Http\Controllers\AccessTokenController;
use Laravel\Passport\Http\Controllers\ApproveAuthorizationController;
use Laravel\Passport\Http\Controllers\DenyAuthorizationController;

Route::prefix(config('passport.path', 'oauth'))
    ->name('passport.')
    ->group(function (): void {
        $oauthServerMiddleware = config('auth-manager.oauth_server')
            ? [
                EnsureOAuthServerEnabled::class,
                EnforceOAuthPkce::class,
                EnforceOAuthResourceIndicator::class,
            ]
            : [];

        // Every throttle here names its own bucket. Without a name, routes share one counter per
        // caller, and application servers call several of these from one address.
        Route::post('/token', [AccessTokenController::class, 'issueToken'])
            ->middleware([...$oauthServerMiddleware, 'throttle:60,1,auth-manager.oauth.token'])
            ->name('token');

        // Relying-party initiated logout. On the `web` middleware so it can reach — and
        // destroy — the session cookie this service owns.
        Route::get('/end-session', EndSessionController::class)
            ->middleware(Mount::webMiddleware())
            ->name('end-session');

        $authorizationMiddleware = [
            // Outer middleware covers success, validation errors and consent denial.
            config('auth-manager.identity_response_issuer') ? IdentityResponseIssuer::class : AppendOAuthAuthorizationResponseIssuer::class,
            ...$oauthServerMiddleware,
            Mount::webMiddleware(),
            EnforceAuthenticationRequest::class.':'.EnforceAuthenticationRequest::CLIENT,
            EnsureOAuthSessionIsFullyAuthenticated::class,
            RequireActiveUser::class,
            PreserveOAuthConsent::class,
            RequireOAuthClientGrant::class,
            AuditOAuthAuthorization::class,
        ];

        // Passport's controller, which also binds a provider-issued impersonation handle
        // (docs/impersonation.md) when the request carries one.
        Route::get('/authorize', [OAuthAuthorizationController::class, 'authorize'])
            ->middleware($authorizationMiddleware)
            ->name('authorizations.authorize');

        Route::middleware([...$authorizationMiddleware, 'throttle:60,1,auth-manager.oauth.decide'])
            ->group(function (): void {
                Route::post('/authorize', [ApproveAuthorizationController::class, 'approve'])
                    ->name('authorizations.approve');
                Route::delete('/authorize', [DenyAuthorizationController::class, 'deny'])
                    ->name('authorizations.deny');
            });
    });

Route::get('/.well-known/jwks.json', ApiKeysController::class)->name('api-catalog.keys');

Route::get('/.well-known/api-catalog/{api}', ApiCatalogController::class)
    ->where('api', '[a-z][a-z0-9-]{0,63}')->name('api-catalog.show');

if (AgentAccess::enabled()) {
    Route::get('/.well-known/oauth-authorization-server', [AgentOAuthController::class, 'metadata'])->name('oauth.metadata.authorization-server');
    Route::prefix('oauth/agents')->name('auth-manager.agents.')->controller(AgentOAuthController::class)->group(function (): void {
        Route::post('register', 'register')->middleware('throttle:10,60,agent-register')->name('register');
        Route::post('token', 'token')->middleware('throttle:90,1,agent-token')->name('token');
        Route::post('revoke', 'revoke')->middleware('throttle:30,1,agent-revoke')->name('revoke');
        Route::post('introspect', ApiIntrospectionController::class)->middleware('throttle:auth-manager.api-introspection')->name('introspect');
        Route::get('authorize', 'authorize')->middleware([Mount::webMiddleware(),
            EnforceAuthenticationRequest::class.':'.EnforceAuthenticationRequest::AGENT,
            EnsureOAuthSessionIsFullyAuthenticated::class, RequireActiveUser::class, 'throttle:30,1,agent-authorize'])->name('authorize');
        Route::middleware([Mount::webMiddleware(), EnforceAuthenticationRequest::class,
            EnsureOAuthSessionIsFullyAuthenticated::class, RequireActiveUser::class])->group(function (): void {
                Route::post('authorize', 'decide')->middleware(['throttle:15,1,agent-decide', AuditOAuthAuthorization::class])->name('decide');
                Route::get('connections', 'connections')->name('connections');
                Route::post('registrations/{id}/forget', 'forget')->whereUuid('id')->middleware('throttle:30,1,agent-disconnect')->name('forget');
                Route::post('connections/{id}/revoke', 'disconnect')->whereUuid('id')->middleware('throttle:30,1,agent-disconnect')->name('disconnect');
            });
    });
    // Personal API tokens, for APIs whose catalog entry offers them (docs/api-authorization.md, section 5).
    Route::prefix('settings/api-tokens')->name('auth-manager.api-tokens.')->controller(ApiTokensController::class)
        ->middleware([Mount::webMiddleware(), EnforceAuthenticationRequest::class,
            EnsureOAuthSessionIsFullyAuthenticated::class, RequireActiveUser::class])->group(function (): void {
                Route::get('/', 'index')->name('index');
                Route::post('/', 'store')->middleware('throttle:10,1,api-token-create')->name('store');
                Route::post('{id}/revoke', 'destroy')->whereUuid('id')->middleware('throttle:30,1,api-token-revoke')->name('destroy');
            });
} elseif (config('auth-manager.oauth_server') || config('auth-manager.identity_response_issuer')) {
    Route::get('/.well-known/oauth-authorization-server', [OAuthMetadataController::class, 'authorizationServer'])
        ->middleware(config('auth-manager.identity_response_issuer') ? IdentityResponseIssuer::class.':metadata' : EnsureOAuthServerEnabled::class)
        ->name('oauth.metadata.authorization-server');
}

if (config('auth-manager.oauth_server') && config('auth-manager.dynamic_client_registration')) {
    Route::prefix(config('passport.path', 'oauth'))
        ->post('/register', OAuthDynamicClientRegistrationController::class)
        ->middleware([EnsureOAuthServerEnabled::class, 'throttle:10,1,auth-manager.oauth.register'])
        ->name('oauth.register');
}

if (config('auth-manager.oauth_server') && config('auth-manager.introspection')) {
    Route::prefix(config('passport.path', 'oauth'))
        ->post('/introspect', OAuthTokenIntrospectionController::class)
        ->middleware([EnsureOAuthServerEnabled::class, 'throttle:300,1,auth-manager.oauth.introspect'])
        ->name('oauth.introspect');
}
