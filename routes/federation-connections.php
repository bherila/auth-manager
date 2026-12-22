<?php

use BWH\AuthManager\Http\Controllers\FederationConnectionController;
use BWH\AuthManager\Http\Middleware\RequireFederation;
use BWH\AuthManager\Support\Mount;
use Illuminate\Support\Facades\Route;

// Another Auth Manager instance asking to sign people in through this one (docs/federation.md,
// "Connecting two instances"). Server to server, with no session; 404 while federation is off.
Route::middleware([Mount::apiMiddleware(), RequireFederation::class])->prefix('/api/federation')->group(function (): void {
    Route::get('/instance', [FederationConnectionController::class, 'instance'])
        ->middleware('throttle:60,1,auth-manager.federation-instance')->name('federation.instance');
    Route::post('/connections', [FederationConnectionController::class, 'open'])
        ->middleware('throttle:auth-manager.federation-connections')->name('federation.connections.open');
    Route::post('/connections/status', [FederationConnectionController::class, 'status'])
        ->middleware('throttle:60,1,auth-manager.federation-connections.status')->name('federation.connections.status');
    Route::post('/connections/collect', [FederationConnectionController::class, 'collect'])
        ->middleware('throttle:20,1,auth-manager.federation-connections.collect')->name('federation.connections.collect');
    // The one call the other way: an instance this one asked checks that the request is from here.
    Route::post('/connections/confirm', [FederationConnectionController::class, 'confirm'])
        ->middleware('throttle:60,1,auth-manager.federation-connections.confirm')->name('federation.connections.confirm');
});
