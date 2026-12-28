<?php

use BWH\AuthManager\Http\Controllers\ApplicationAdmissionsController;
use BWH\AuthManager\Http\Controllers\ApplicationCodeRedemptionsController;
use BWH\AuthManager\Http\Controllers\ApplicationIconController;
use BWH\AuthManager\Http\Controllers\IdentityMergeFeedController;
use BWH\AuthManager\Http\Controllers\IdentityProfileController;
use BWH\AuthManager\Http\Controllers\IdentityReconciliationController;
use BWH\AuthManager\Http\Controllers\IdentityStatusController;
use BWH\AuthManager\Http\Middleware\AuthenticateReconciliationClient;
use BWH\AuthManager\Support\Mount;
use Illuminate\Support\Facades\Route;

Route::get('/api/application-icons/{digest}.png', [ApplicationIconController::class, 'show'])
    ->where('digest', '[a-f0-9]{64}')->middleware(Mount::apiMiddleware())->name('application-icon');

// The per-IP budget runs before client authentication and only bounds unauthenticated traffic.
// Each authenticated client then has its own budget per operation, enforced by
// AuthenticateReconciliationClient itself once the client is known (see auth-manager.reconciliation):
// a route `throttle:` would be sorted ahead of authentication and key on the IP instead.
Route::prefix('/api/reconciliation')
    ->middleware([Mount::apiMiddleware(), 'throttle:auth-manager.reconciliation-ip'])
    ->group(function (): void {
        Route::post('/application-icon', [ApplicationIconController::class, 'publish'])
            ->middleware(AuthenticateReconciliationClient::class.':icon')->name('reconciliation.application-icon');
        Route::post('/application-artwork', [ApplicationIconController::class, 'artwork'])
            ->middleware(AuthenticateReconciliationClient::class.':artwork')->name('reconciliation.application-artwork');
        Route::post('/identity-status', IdentityStatusController::class)
            ->middleware(AuthenticateReconciliationClient::class.':status')
            ->name('reconciliation.identity-status');
        // Profile data only with the credential that person's own sign-in gave this client
        // (docs/identity-profile-refresh.md), in a budget of its own.
        Route::post('/identity-profile', IdentityProfileController::class)
            ->middleware(AuthenticateReconciliationClient::class.':profile')
            ->name('reconciliation.identity-profile');
        Route::get('/identity-tombstones', [IdentityReconciliationController::class, 'index'])
            ->middleware(AuthenticateReconciliationClient::class.':tombstones')
            ->name('reconciliation.identity-tombstones.index');
        Route::put('/identity-tombstones/{tombstone}/acknowledgement', [IdentityReconciliationController::class, 'acknowledge'])
            ->middleware(AuthenticateReconciliationClient::class.':tombstones')
            ->whereUuid('tombstone')
            ->name('reconciliation.identity-tombstones.acknowledge');
        // Accounts merged into another (docs/identity-merges.md). Apart from deletions on purpose:
        // an application that knows only the tombstone feed would delete the person's records.
        Route::get('/identity-merges', [IdentityMergeFeedController::class, 'index'])
            ->middleware(AuthenticateReconciliationClient::class.':tombstones')
            ->name('reconciliation.identity-merges.index');
        Route::put('/identity-merges/{merge}/acknowledgement', [IdentityMergeFeedController::class, 'acknowledge'])
            ->middleware(AuthenticateReconciliationClient::class.':tombstones')
            ->whereUuid('merge')
            ->name('reconciliation.identity-merges.acknowledge');
        Route::get('/admissions', ApplicationAdmissionsController::class)
            ->middleware(AuthenticateReconciliationClient::class.':admissions')
            ->name('reconciliation.admissions');
        Route::get('/code-redemptions', ApplicationCodeRedemptionsController::class)
            ->middleware(AuthenticateReconciliationClient::class.':admissions')
            ->name('reconciliation.code-redemptions');
    });
