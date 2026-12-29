<?php

use BWH\Auth\Http\Middleware\RequireActiveUser;
use BWH\AuthManager\Http\Controllers\AccessGroupAdminController;
use BWH\AuthManager\Http\Controllers\AccessInvitationController;
use BWH\AuthManager\Http\Controllers\AccessListAdminController;
use BWH\AuthManager\Http\Controllers\AccountSettingsController;
use BWH\AuthManager\Http\Controllers\ApiClientAdminController;
use BWH\AuthManager\Http\Controllers\ApplicationAccessController;
use BWH\AuthManager\Http\Controllers\ApplicationIconAdminController;
use BWH\AuthManager\Http\Controllers\ApplicationMinimumSignInController;
use BWH\AuthManager\Http\Controllers\ApplicationRegistryController;
use BWH\AuthManager\Http\Controllers\ApplicationSignInReturnController;
use BWH\AuthManager\Http\Controllers\AuditLogController;
use BWH\AuthManager\Http\Controllers\DirectoryAdminController;
use BWH\AuthManager\Http\Controllers\EmailProofController;
use BWH\AuthManager\Http\Controllers\EmergencyAccessAdminController;
use BWH\AuthManager\Http\Controllers\FederatedSignInController;
use BWH\AuthManager\Http\Controllers\FederationAdminController;
use BWH\AuthManager\Http\Controllers\FederationConnectionAdminController;
use BWH\AuthManager\Http\Controllers\HomeController;
use BWH\AuthManager\Http\Controllers\IdentityLifecycleController;
use BWH\AuthManager\Http\Controllers\IdentityMergeAdminController;
use BWH\AuthManager\Http\Controllers\ImpersonationAdminController;
use BWH\AuthManager\Http\Controllers\InvitationAcceptanceController;
use BWH\AuthManager\Http\Controllers\InvitationAgentController;
use BWH\AuthManager\Http\Controllers\InvitationGroupsController;
use BWH\AuthManager\Http\Controllers\InviteCodeController;
use BWH\AuthManager\Http\Controllers\LinkedIdentityAdminController;
use BWH\AuthManager\Http\Controllers\LinkedIdentityController;
use BWH\AuthManager\Http\Controllers\LocaleController;
use BWH\AuthManager\Http\Controllers\LoginController;
use BWH\AuthManager\Http\Controllers\MailDeliveryController;
use BWH\AuthManager\Http\Controllers\ManagedSignInController;
use BWH\AuthManager\Http\Controllers\ManagementController;
use BWH\AuthManager\Http\Controllers\OAuthUserController;
use BWH\AuthManager\Http\Controllers\PasskeyOfferController;
use BWH\AuthManager\Http\Controllers\PasswordResetController;
use BWH\AuthManager\Http\Controllers\SignInAgainController;
use BWH\AuthManager\Http\Controllers\SignUpController;
use BWH\AuthManager\Http\Middleware\ApplicationAccessResponse;
use BWH\AuthManager\Http\Middleware\Authenticate;
use BWH\AuthManager\Http\Middleware\RequireFederation;
use BWH\AuthManager\Http\Middleware\RequireProviderAdmin;
use BWH\AuthManager\Services\Federation\FederatedSignIn;
use BWH\AuthManager\Services\Invitations\AccessInvitationService;
use BWH\AuthManager\Support\Mount;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

Route::get('/', HomeController::class)->name('home');
Route::post('/language', LocaleController::class)->middleware('throttle:30,1,auth-manager.locale')->name('locale');

Route::get('/login', [LoginController::class, 'show'])->name('login');
Route::post('/login', [LoginController::class, 'login'])->middleware('throttle:auth-manager.password-login');
Route::post('/login/challenge/resend', [LoginController::class, 'resendPasswordChallenge'])->middleware('throttle:10,1,auth-manager.login.challenge.resend')->name('login.challenge.resend');
Route::post('/login/challenge/cancel', [LoginController::class, 'cancelPasswordChallenge'])->middleware('throttle:30,1,auth-manager.login.challenge.cancel')->name('login.challenge.cancel');
Route::post('/login/email-code', [LoginController::class, 'requestEmailCode'])->middleware('throttle:auth-manager.email-code')->name('login.email-code');
// Identity federation's sign-in steps (docs/federation.md, "Signing in"). 404 while federation is off.
Route::middleware(RequireFederation::class)->group(function (): void {
    Route::post('/login/continue', [FederatedSignInController::class, 'route'])->middleware('throttle:auth-manager.login-route')->name('login.continue');
    Route::post('/login/route', [FederatedSignInController::class, 'lookup'])->middleware('throttle:auth-manager.login-lookup')->name('login.route');
    Route::post('/login/change-email', [FederatedSignInController::class, 'reset'])->middleware('throttle:30,1,auth-manager.login.change-email')->name('login.change-email');
    Route::post('/login/federation/start', [FederatedSignInController::class, 'start'])->middleware('throttle:20,1,auth-manager.federation.start')->name('login.federation.start');
    Route::get('/login/federation/{provider}/callback', [FederatedSignInController::class, 'callback'])
        ->where('provider', '[a-z][a-z0-9-]{0,63}')->middleware('throttle:30,1,auth-manager.federation.callback')->name('login.federation.callback');
});
Route::post('/login/federation/link/cancel', [FederatedSignInController::class, 'cancelLink'])->middleware('throttle:30,1,auth-manager.federation.link.cancel')->name('login.federation.link.cancel');
Route::get('/forgot-password', [PasswordResetController::class, 'request'])->name('password.request');
Route::post('/forgot-password', [PasswordResetController::class, 'email'])->middleware('throttle:auth-manager.password-reset-request')->name('password.email');
Route::get('/reset-password/{token}', [PasswordResetController::class, 'edit'])->name('password.reset');
Route::post('/reset-password', [PasswordResetController::class, 'update'])->middleware('throttle:auth-manager.password-reset')->name('password.update');
// The confirmation link mailed to an account's address, for its recipient: signed in or not.
Route::middleware('throttle:30,1,auth-manager.email-proof')->prefix('/email/confirm/{user}')->whereNumber('user')->group(function (): void {
    Route::get('/', [EmailProofController::class, 'show'])->name('email-proof');
    Route::post('/', [EmailProofController::class, 'confirm'])->name('email-proof.confirm');
});
Route::post('/login/dev', [LoginController::class, 'devLogin'])->middleware('throttle:60,1,auth-manager.login.dev')->name('login.dev');
Route::post('/login/dev-by-id', [LoginController::class, 'devLoginById'])->middleware('throttle:60,1,auth-manager.login.dev')->name('login.dev.by-id');

Route::post('/logout', function (Request $request) {
    Auth::logout();
    $request->session()->invalidate();
    $request->session()->regenerateToken();
    FederatedSignIn::afterLogout($request);

    return redirect()->route('auth-manager.home');
})->name('logout');

Route::middleware([Authenticate::class, RequireActiveUser::class])->group(function (): void {
    Route::get('/applications', HomeController::class)->name('applications');
    Route::get('/sign-in-return', ApplicationSignInReturnController::class)->name('sign-in-return');
    // Offered once after a forgotten password was replaced (docs/account-security.md).
    Route::get('/passkey-offer', PasskeyOfferController::class)->name('passkey-offer');
    Route::get('/settings', [AccountSettingsController::class, 'show'])->name('settings.account');
    Route::post('/settings/password/verify', [AccountSettingsController::class, 'verifyPasswordChange'])->middleware('throttle:5,1,auth-manager.settings.password.verify')->name('settings.password.verify');
    Route::delete('/settings/password', [AccountSettingsController::class, 'removePassword'])->middleware('throttle:5,1,auth-manager.settings.password.remove')->name('settings.password.remove');
    Route::put('/settings/password', [AccountSettingsController::class, 'changePassword'])->middleware('throttle:5,1,auth-manager.settings.password.change')->name('settings.password');
    Route::delete('/settings/trusted-devices', [AccountSettingsController::class, 'revokeTrustedDevices'])->middleware('throttle:30,1,auth-manager.settings.trusted-devices')->name('settings.trusted-devices.destroy-all');
    Route::delete('/settings/trusted-devices/{device}', [AccountSettingsController::class, 'revokeTrustedDevice'])->whereNumber('device')->middleware('throttle:30,1,auth-manager.settings.trusted-devices')->name('settings.trusted-devices.destroy');
    // Signing in again before an action that needs a recent sign-in (docs/account-security.md).
    Route::get('/sign-in-again', [SignInAgainController::class, 'start'])->middleware('throttle:20,1,auth-manager.sign-in-again')->name('sign-in-again');
    Route::get('/sign-in-again/return', [SignInAgainController::class, 'finish'])->middleware('throttle:30,1,auth-manager.sign-in-again.return')->name('sign-in-again.return');
    Route::get('/api/session/fresh-sign-in', [SignInAgainController::class, 'status'])->middleware('throttle:120,1,auth-manager.fresh-sign-in')->name('session.fresh-sign-in');
});

// Linking an upstream identity this browser just signed in as (docs/federation.md).
Route::middleware([Authenticate::class, RequireActiveUser::class, RequireFederation::class])->group(function (): void {
    Route::get('/settings/linked-identities/confirm', [LinkedIdentityController::class, 'confirm'])->name('settings.linked-identities.confirm');
    Route::post('/settings/linked-identities', [LinkedIdentityController::class, 'store'])->middleware('throttle:10,1,auth-manager.linked-identities.self')->name('settings.linked-identities.store');
});

Route::get('/settings/passkeys', [AccountSettingsController::class, 'passkeys'])
    ->middleware([Authenticate::class, RequireActiveUser::class])
    ->name('settings.passkeys');

Route::middleware([Authenticate::class, RequireProviderAdmin::class])->group(function (): void {
    Route::view('/admin/users', 'admin.users')->name('admin.users');
    Route::get('/admin/applications', [ApplicationRegistryController::class, 'page'])->name('admin.applications');
    Route::get('/admin/federation', [FederationAdminController::class, 'page'])
        ->middleware('throttle:60,1,auth-manager.admin.federation')->name('admin.federation');
    Route::get('/admin/identity-lifecycle', [IdentityLifecycleController::class, 'page'])->name('admin.identity-lifecycle');
    Route::get('/admin/mail-delivery', [MailDeliveryController::class, 'page'])->name('admin.mail-delivery');
    Route::get('/admin/audit-log', [AuditLogController::class, 'page'])->name('admin.audit-log');
    // Clients and tokens that use the instance's APIs (docs/agent-pilot.md, "Administration").
    Route::controller(ApiClientAdminController::class)->group(function (): void {
        Route::prefix('/admin/api-clients')->group(function (): void {
            Route::get('/', 'index')->middleware('throttle:60,1,auth-manager.admin.api-clients')->name('admin.api-clients');
            Route::get('/{fingerprint}', 'show')->where('fingerprint', '[0-9a-f]{64}')
                ->middleware('throttle:60,1,auth-manager.admin.api-clients.show')->name('admin.api-clients.show');
            Route::post('/{fingerprint}/revoke', 'revoke')->where('fingerprint', '[0-9a-f]{64}')
                ->middleware('throttle:10,1,auth-manager.admin.api-clients.revoke')->name('admin.api-clients.revoke');
        });
        Route::prefix('/admin/users/{user}/api-access')->group(function (): void {
            Route::get('/', 'person')->whereNumber('user')
                ->middleware('throttle:60,1,auth-manager.admin.api-access')->name('admin.users.api-access');
            Route::post('/revoke', 'revokePerson')->whereNumber('user')
                ->middleware('throttle:10,1,auth-manager.admin.api-access.revoke')->name('admin.users.api-access.revoke');
            Route::post('/connections/{id}/revoke', 'revokeConnection')->whereNumber('user')->whereUuid('id')
                ->middleware('throttle:30,1,auth-manager.admin.api-access.connection')->name('admin.users.api-access.connection');
            Route::post('/tokens/{id}/revoke', 'revokeToken')->whereNumber('user')->whereUuid('id')
                ->middleware('throttle:30,1,auth-manager.admin.api-access.token')->name('admin.users.api-access.token');
        });
    });

    // Every write here spends the administrator's default write budget; a route that sends mail, fetches
    // or decides sign-in also has a tighter one of its own.
    Route::prefix('/api/admin')->middleware('throttle:auth-manager.admin-writes')->group(function (): void {
        Route::get('/applications', [ApplicationRegistryController::class, 'index'])->name('admin.applications.index');
        Route::post('/applications', [ApplicationRegistryController::class, 'store'])->name('admin.applications.store');
        Route::put('/applications/{application}', [ApplicationRegistryController::class, 'update'])->name('admin.applications.update');
        Route::get('/identity-lifecycle', [IdentityLifecycleController::class, 'index']);
        Route::get('/users', [DirectoryAdminController::class, 'index']);
        Route::get('/users/{user}', [DirectoryAdminController::class, 'show'])->whereNumber('user');
        // Creating an account emails its address.
        Route::post('/users', [DirectoryAdminController::class, 'store'])->middleware('throttle:20,1,auth-manager.admin.users.store');
        Route::patch('/users/{user}/name', [DirectoryAdminController::class, 'updateName']);
        Route::patch('/users/{user}/email', [DirectoryAdminController::class, 'updateEmail']);
        Route::put('/users/{user}/provider-administrator', [DirectoryAdminController::class, 'updateAdministrator']);
        Route::post('/users/{user}/disable', [DirectoryAdminController::class, 'disable']);
        Route::post('/users/{user}/enable', [DirectoryAdminController::class, 'enable']);
        Route::put('/users/{user}/password', [DirectoryAdminController::class, 'resetPassword']);
        Route::delete('/users/{user}/passkeys', [DirectoryAdminController::class, 'removePasskeys']);
        Route::post('/users/{user}/recovery', [DirectoryAdminController::class, 'sendRecovery'])->middleware('throttle:10,1,auth-manager.admin.users.recovery');
        Route::post('/users/{user}/email-proof', [DirectoryAdminController::class, 'sendEmailProof'])->middleware('throttle:10,1,auth-manager.admin.users.email-proof');
        Route::put('/users/{user}/email-confirmation', [DirectoryAdminController::class, 'updateEmailConfirmation'])->middleware('throttle:20,1,auth-manager.admin.users.email-confirmation');
        Route::delete('/users/{user}', [DirectoryAdminController::class, 'destroy']);
        // Two accounts, one person (docs/identity-merges.md). {user} is the account that is kept.
        Route::get('/users/{user}/merges', [IdentityMergeAdminController::class, 'index'])->whereNumber('user');
        Route::post('/users/{user}/merges/preview', [IdentityMergeAdminController::class, 'preview'])->whereNumber('user')->middleware('throttle:30,1,auth-manager.admin.users.merge-preview');
        Route::post('/users/{user}/merges', [IdentityMergeAdminController::class, 'store'])->whereNumber('user')->middleware('throttle:10,1,auth-manager.admin.users.merge');
        Route::put('/users/{user}/clients/{client}', [DirectoryAdminController::class, 'grantClient']);
        Route::delete('/users/{user}/clients/{client}', [DirectoryAdminController::class, 'revokeClient']);
        // "View as…" (docs/impersonation.md): off unless AUTH_MANAGER_IMPERSONATION_APPLICATIONS.
        Route::get('/users/{user}/impersonations', [ImpersonationAdminController::class, 'index'])->whereNumber('user');
        Route::post('/users/{user}/impersonations', [ImpersonationAdminController::class, 'store'])->whereNumber('user')->middleware('throttle:10,1,auth-manager.admin.users.impersonate');
        Route::delete('/users/{user}/impersonations/{impersonation}', [ImpersonationAdminController::class, 'destroy'])
            ->whereNumber('user')->where('impersonation', '[A-Za-z0-9]{1,64}');
        Route::get('/groups', [AccessGroupAdminController::class, 'index']);
        Route::post('/groups', [AccessGroupAdminController::class, 'store']);
        Route::patch('/groups/{group}', [AccessGroupAdminController::class, 'update'])->whereNumber('group');
        Route::delete('/groups/{group}', [AccessGroupAdminController::class, 'destroy'])->whereNumber('group');
        Route::put('/groups/{group}/members/{user}', [AccessGroupAdminController::class, 'addMember'])->whereNumber('group');
        Route::delete('/groups/{group}/members/{user}', [AccessGroupAdminController::class, 'removeMember'])->whereNumber('group');
        Route::put('/groups/{group}/groups/{member}', [AccessGroupAdminController::class, 'addMemberGroup'])->whereNumber('group')->whereNumber('member');
        Route::delete('/groups/{group}/groups/{member}', [AccessGroupAdminController::class, 'removeMemberGroup'])->whereNumber('group')->whereNumber('member');
        Route::put('/groups/{group}/auto-join', [AccessGroupAdminController::class, 'setAutoJoin'])->whereNumber('group');
        // Identity federation (docs/federation.md). Reads always answer, read-only while it is off;
        // writes answer 404 until AUTH_MANAGER_FEDERATION_ENABLED. Each write has its own bucket.
        Route::get('/federation', [FederationAdminController::class, 'index']);
        Route::middleware(RequireFederation::class)->prefix('/federation')->group(function (): void {
            Route::post('/providers', [FederationAdminController::class, 'storeProvider'])
                ->middleware('throttle:20,1,auth-manager.federation.providers.store');
            Route::patch('/providers/{provider}', [FederationAdminController::class, 'updateProvider'])
                ->where('provider', '[a-z][a-z0-9-]{0,63}')->middleware('throttle:20,1,auth-manager.federation.providers.update');
            Route::delete('/providers/{provider}', [FederationAdminController::class, 'destroyProvider'])
                ->where('provider', '[a-z][a-z0-9-]{0,63}')->middleware('throttle:20,1,auth-manager.federation.providers.destroy');
            // Connecting two Auth Manager instances: this one signing in through another...
            Route::get('/connection', [FederationConnectionAdminController::class, 'show']);
            Route::post('/connection', [FederationConnectionAdminController::class, 'start'])
                ->middleware('throttle:10,1,auth-manager.federation.connection.start');
            Route::get('/connection/status', [FederationConnectionAdminController::class, 'status'])
                ->middleware('throttle:30,1,auth-manager.federation.connection.status');
            Route::post('/connection/finish', [FederationConnectionAdminController::class, 'finish'])
                ->middleware('throttle:10,1,auth-manager.federation.connection.finish');
            Route::delete('/connection', [FederationConnectionAdminController::class, 'cancel'])
                ->middleware('throttle:20,1,auth-manager.federation.connection.cancel');
            // ...and another asking to sign in through this one.
            Route::post('/connection-requests/find', [FederationConnectionAdminController::class, 'find'])
                ->middleware('throttle:10,1,auth-manager.federation.connection-requests.find');
            Route::post('/connection-requests/approve', [FederationConnectionAdminController::class, 'approve'])
                ->middleware('throttle:10,1,auth-manager.federation.connection-requests.approve');
            Route::post('/connection-requests/deny', [FederationConnectionAdminController::class, 'deny'])
                ->middleware('throttle:10,1,auth-manager.federation.connection-requests.deny');
            Route::post('/rules', [FederationAdminController::class, 'storeRule'])
                ->middleware('throttle:20,1,auth-manager.federation.rules.store');
            Route::patch('/rules/{rule}', [FederationAdminController::class, 'updateRule'])
                ->whereNumber('rule')->middleware('throttle:20,1,auth-manager.federation.rules.update');
            Route::delete('/rules/{rule}', [FederationAdminController::class, 'destroyRule'])
                ->whereNumber('rule')->middleware('throttle:20,1,auth-manager.federation.rules.destroy');
        });
        Route::get('/users/{user}/linked-identities', [LinkedIdentityAdminController::class, 'index'])->whereNumber('user');
        Route::post('/users/{user}/linked-identities', [LinkedIdentityAdminController::class, 'store'])
            ->whereNumber('user')->middleware([RequireFederation::class, 'throttle:10,1,auth-manager.linked-identities.store']);
        Route::delete('/users/{user}/linked-identities/{linkedIdentity}', [LinkedIdentityAdminController::class, 'destroy'])
            ->whereNumber('user')->whereNumber('linkedIdentity')->middleware('throttle:10,1,auth-manager.linked-identities.destroy');
        Route::get('/emergency-access', [EmergencyAccessAdminController::class, 'index']);
        Route::put('/users/{user}/emergency-access', [EmergencyAccessAdminController::class, 'update'])
            ->whereNumber('user')->middleware('throttle:10,1,auth-manager.emergency-access.update');
        Route::delete('/users/{user}/emergency-access', [EmergencyAccessAdminController::class, 'destroy'])
            ->whereNumber('user')->middleware('throttle:10,1,auth-manager.emergency-access.destroy');
        Route::get('/users/{user}/applications', [AccessListAdminController::class, 'personApplications'])->whereNumber('user');
        // The audit log, read-only (docs/audit-log.md). An export is its own, smaller budget.
        Route::get('/audit-log', [AuditLogController::class, 'index'])->middleware('throttle:120,1,auth-manager.audit-log.index');
        Route::get('/audit-log/export', [AuditLogController::class, 'export'])->middleware('throttle:5,1,auth-manager.audit-log.export');
        // Launcher icons (docs/application-registry.md, "Icons"). A lookup and an import fetch from
        // the application's own site, so they share a small budget.
        Route::prefix('/applications/{application:key}/icon')->group(function (): void {
            Route::post('/lookup', [ApplicationIconAdminController::class, 'lookup'])->middleware('throttle:10,1,auth-manager.application-icon.fetch');
            Route::post('/import', [ApplicationIconAdminController::class, 'import'])->middleware('throttle:10,1,auth-manager.application-icon.fetch');
            Route::post('/upload', [ApplicationIconAdminController::class, 'upload'])->middleware('throttle:20,1,auth-manager.application-icon.upload');
            Route::put('/', [ApplicationIconAdminController::class, 'update'])->middleware('throttle:20,1,auth-manager.application-icon.update');
            Route::delete('/', [ApplicationIconAdminController::class, 'destroy'])->middleware('throttle:20,1,auth-manager.application-icon.destroy');
        });
        // The weakest sign-in an application accepts (docs/minimum-sign-in.md).
        Route::get('/applications/{application:key}/minimum-sign-in', [ApplicationMinimumSignInController::class, 'show'])
            ->middleware('throttle:60,1,auth-manager.minimum-sign-in');
        Route::put('/applications/{application:key}/minimum-sign-in', [ApplicationMinimumSignInController::class, 'update'])
            ->middleware('throttle:20,1,auth-manager.minimum-sign-in.update');
        Route::get('/access-lists', [AccessListAdminController::class, 'applications']);
        Route::prefix('/applications/{application:key}/access')->group(function (): void {
            Route::get('/', [AccessListAdminController::class, 'index']);
            Route::post('/invitation-agent', [InvitationAgentController::class, 'connect'])->middleware('throttle:5,1,auth-manager.invitation-agent.connect');
            Route::delete('/invitation-agent', [InvitationAgentController::class, 'revoke'])->middleware('throttle:15,1,auth-manager.invitation-agent.revoke');
            Route::get('/referrals', [AccessListAdminController::class, 'referrals'])->middleware('throttle:30,1,auth-manager.referrals');
            Route::get('/cleanup', [AccessListAdminController::class, 'previewCleanup']);
            Route::post('/cleanup', [AccessListAdminController::class, 'cleanup'])->middleware('throttle:10,1,auth-manager.access-cleanup');
            Route::put('/entries', [AccessListAdminController::class, 'update']);
            Route::delete('/entries/{entry}', [AccessListAdminController::class, 'destroy'])->whereNumber('entry');
            Route::get('/effective/{user}', [AccessListAdminController::class, 'effective'])->whereNumber('user');
            Route::put('/invite-settings', [AccessListAdminController::class, 'updateInviteSettings']);
            Route::put('/allowances/{user}', [AccessListAdminController::class, 'updateAllowance'])->whereNumber('user');
            Route::delete('/allowances/{user}', [AccessListAdminController::class, 'destroyAllowance'])->whereNumber('user');
            Route::get('/invitations', [InvitationGroupsController::class, 'index']);
            Route::put('/invitations/{invitation}/groups', [InvitationGroupsController::class, 'update'])->whereNumber('invitation');
            Route::post('/codes', [AccessListAdminController::class, 'storeCode']);
            Route::delete('/codes/{code}', [AccessListAdminController::class, 'revokeCode'])->whereNumber('code');
        });
    });
});

// The identity claim relying applications read after exchanging their code.
// Bound to the token's subject, never to a client-supplied identifier.
Route::get('/api/oauth/user', OAuthUserController::class)
    ->middleware('auth:'.Mount::apiGuard())
    ->name('oauth.user');

// Application administration is decided by the delegated API, not provider-admin status.
Route::get('/applications/manage', [ApplicationAccessController::class, 'directory'])
    ->middleware([Authenticate::class, RequireActiveUser::class, ApplicationAccessResponse::class])
    ->name('applications.manage');

Route::middleware([Authenticate::class, RequireActiveUser::class, ApplicationAccessResponse::class, 'throttle:auth-manager.access-writes'])
    ->prefix('/applications/{application}/access')->group(function (): void {
        Route::get('/sign-in', [ManagedSignInController::class, 'index'])->name('applications.access.sign-in');
        Route::post('/sign-in/preview', [ManagedSignInController::class, 'preview'])->middleware('throttle:auth-manager.sign-in-preview')->name('applications.access.sign-in.preview');
        Route::post('/sign-in/apply', [ManagedSignInController::class, 'apply'])->name('applications.access.sign-in.apply');
        Route::get('/', [ApplicationAccessController::class, 'index'])->name('applications.access');
        Route::post('/browse', [ApplicationAccessController::class, 'browse'])->name('applications.access.browse');
        Route::post('/update', [ApplicationAccessController::class, 'update'])->name('applications.access.update');
        // Contract version 3 only: take away the access the actor manages, keeping the account.
        Route::post('/remove', [ApplicationAccessController::class, 'remove'])->name('applications.access.remove');
        // Contract version 2 only: create an application account for a grant holder.
        Route::post('/provision', [ApplicationAccessController::class, 'provision'])->name('applications.access.provision');
        // Invitations by email; off unless AUTH_MANAGER_INVITATIONS_ENABLED.
        Route::post('/invitations', [AccessInvitationController::class, 'store'])->name('applications.access.invitations.store');
        Route::post('/invitations/{invitation}/access', [AccessInvitationController::class, 'update'])
            ->whereNumber('invitation')->name('applications.access.invitations.update');
        Route::post('/invitations/{invitation}/resend', [AccessInvitationController::class, 'resend'])
            ->whereNumber('invitation')->name('applications.access.invitations.resend');
        Route::post('/invitations/{invitation}/revoke', [AccessInvitationController::class, 'revoke'])
            ->whereNumber('invitation')->name('applications.access.invitations.revoke');
    });

// Where an invite code is entered: signed in or not. Its own per-IP budget, tighter than links':
// a chosen code can be short.
Route::middleware([ApplicationAccessResponse::class])->prefix('/codes')->group(function (): void {
    Route::get('/', [InviteCodeController::class, 'show'])->middleware('throttle:auth-manager.invitations')->name('invite-codes.show');
    Route::get('/sign-in', [InviteCodeController::class, 'signIn'])->middleware('throttle:auth-manager.invitations')->name('invite-codes.sign-in');
    Route::post('/', [InviteCodeController::class, 'redeem'])->middleware('throttle:auth-manager.invite-codes')->name('invite-codes.redeem');
});

// The provider's sign-up page for an application that takes sign-ups: signed in or not. Asking for a
// link sends email, so it has its own per-IP budget.
Route::middleware([ApplicationAccessResponse::class])->prefix('/sign-up/{application}')->where(['application' => '[a-z][a-z0-9-]{0,63}'])->group(function (): void {
    Route::get('/', [SignUpController::class, 'show'])->middleware('throttle:auth-manager.invitations')->name('sign-up.show');
    Route::post('/', [SignUpController::class, 'store'])->middleware('throttle:auth-manager.sign-up')->name('sign-up.store');
    Route::get('/sign-in', [SignUpController::class, 'signIn'])->middleware('throttle:auth-manager.invitations')->name('sign-up.sign-in');
});

// An invitation link, for its recipient: signed in or not.
Route::middleware([ApplicationAccessResponse::class, 'throttle:auth-manager.invitations'])->prefix('/invitations')->group(function (): void {
    Route::get('/accepted', [InvitationAcceptanceController::class, 'accepted'])->name('invitations.accepted');
    Route::prefix('/{token}')->where(['token' => AccessInvitationService::TOKEN_PATTERN])->group(function (): void {
        Route::get('/', [InvitationAcceptanceController::class, 'show'])->name('invitations.show');
        Route::post('/accept', [InvitationAcceptanceController::class, 'accept'])->name('invitations.accept');
        Route::post('/code', [InvitationAcceptanceController::class, 'sendCode'])->name('invitations.code');
        Route::get('/sign-in', [InvitationAcceptanceController::class, 'signIn'])->name('invitations.sign-in');
        Route::post('/sign-out', [InvitationAcceptanceController::class, 'signOut'])->name('invitations.sign-out');
    });
});

Route::middleware([Authenticate::class, RequireActiveUser::class, 'throttle:30,1,auth-manager.management'])
    ->prefix('/settings/management')->name('management.')->group(function (): void {
        Route::get('/', [ManagementController::class, 'settings'])->name('settings');
        Route::post('/connect', [ManagementController::class, 'connect'])->name('connect');
        Route::post('/revoke', [ManagementController::class, 'revoke'])->name('revoke');
        Route::get('/{id}', [ManagementController::class, 'review'])->where('id', '[A-Za-z0-9]{40}')->name('review');
        Route::post('/{id}', [ManagementController::class, 'apply'])->where('id', '[A-Za-z0-9]{40}')->name('apply');
    });
