<?php

use BWH\AuthManager\Http\Controllers\ApplicationInvitationController;
use BWH\AuthManager\Http\Controllers\ApplicationInviteAdministrationController;
use BWH\AuthManager\Http\Controllers\ApplicationInviteLinkController;
use BWH\AuthManager\Http\Controllers\InvitationMcpController;
use BWH\AuthManager\Http\Controllers\ManagementController;
use BWH\AuthManager\Http\Middleware\AuthenticateApplicationInvitationRequest;
use BWH\AuthManager\Support\Mount;
use Illuminate\Support\Facades\Route;

// Admission invitations an application requests for itself; see docs/application-invitations.md.
// Off for every application until it is listed in AUTH_MANAGER_APPLICATION_INVITATIONS.
Route::prefix('/api/application-invitations')
    ->middleware([Mount::apiMiddleware(), 'throttle:60,1,auth-manager.application-invitations', AuthenticateApplicationInvitationRequest::class])
    ->group(function (): void {
        Route::post('/', [ApplicationInvitationController::class, 'store'])->name('application-invitations.store');
        // A read, but a POST: the actor assertion covers a body.
        Route::post('/authority', [ApplicationInvitationController::class, 'authority'])->name('application-invitations.authority');
        // A read, but a POST, like the authority: the actor assertion covers a body.
        Route::post('/{invitation}/status', [ApplicationInvitationController::class, 'show'])
            ->whereNumber('invitation')->name('application-invitations.show');
        Route::post('/{invitation}/resend', [ApplicationInvitationController::class, 'resend'])
            ->whereNumber('invitation')->name('application-invitations.resend');
        Route::post('/{invitation}/revoke', [ApplicationInvitationController::class, 'revoke'])
            ->whereNumber('invitation')->name('application-invitations.revoke');
    });

// An application's own invite codes and invite allowances, and codes it redeems for its people; see
// docs/application-invitations.md, "Codes and allowances". Every call is a POST: the actor
// assertion covers a body. Managing needs AUTH_MANAGER_APPLICATION_ADMINISTRATION too.
Route::prefix('/api/application-invite-codes')
    ->middleware([Mount::apiMiddleware(), 'throttle:60,1,auth-manager.application-invite-codes', AuthenticateApplicationInvitationRequest::class])
    ->group(function (): void {
        Route::post('/', [ApplicationInviteAdministrationController::class, 'storeCode'])->name('application-invite-codes.store');
        Route::post('/list', [ApplicationInviteAdministrationController::class, 'codes'])->name('application-invite-codes.index');
        Route::post('/redeem', [ApplicationInviteAdministrationController::class, 'redeem'])->name('application-invite-codes.redeem');
        Route::post('/{code}/revoke', [ApplicationInviteAdministrationController::class, 'revokeCode'])
            ->whereNumber('code')->name('application-invite-codes.revoke');
    });

// Links someone makes to invite one person themselves; see "Personal links" there. Like an email
// invitation, making one needs only that the person may invite.
Route::prefix('/api/application-invite-links')
    ->middleware([Mount::apiMiddleware(), 'throttle:60,1,auth-manager.application-invite-links', AuthenticateApplicationInvitationRequest::class])
    ->group(function (): void {
        Route::post('/', [ApplicationInviteLinkController::class, 'store'])->name('application-invite-links.store');
        Route::post('/list', [ApplicationInviteLinkController::class, 'index'])->name('application-invite-links.index');
        Route::post('/{link}/revoke', [ApplicationInviteLinkController::class, 'revoke'])
            ->whereNumber('link')->name('application-invite-links.revoke');
    });

Route::prefix('/api/application-invite-allowances')
    ->middleware([Mount::apiMiddleware(), 'throttle:60,1,auth-manager.application-invite-allowances', AuthenticateApplicationInvitationRequest::class])
    ->group(function (): void {
        Route::post('/list', [ApplicationInviteAdministrationController::class, 'allowances'])->name('application-invite-allowances.index');
        Route::post('/set', [ApplicationInviteAdministrationController::class, 'setAllowance'])->name('application-invite-allowances.set');
        Route::post('/remove', [ApplicationInviteAdministrationController::class, 'removeAllowance'])->name('application-invite-allowances.remove');
    });

// Keep the stateless agent transport outside the browser session and client-credentials API.
Route::post('/api/mcp/invitations', InvitationMcpController::class)
    ->middleware([Mount::apiMiddleware(), 'throttle:60,1,auth-manager.invitation-agent'])->name('invitation-agent');

Route::middleware([Mount::apiMiddleware(), 'throttle:30,1,auth-manager.management-api'])->group(function (): void {
    Route::post('/api/mcp/management', [ManagementController::class, 'mcp'])->name('management.mcp');
    Route::post('/api/management/preview', [ManagementController::class, 'preview'])->name('management.preview');
});
