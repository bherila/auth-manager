<?php

use BWH\AuthManager\Http\Controllers\BrevoFeedbackController;
use BWH\AuthManager\Support\Mount;
use Illuminate\Support\Facades\Route;

// Delivery feedback from the mail provider (docs/mail-delivery.md). Embedded, it sits under the mount
// prefix and, like every embedded route, runs in the provider's database context; it matches only the
// provider's own recorded messages. No session or CSRF: the caller is Brevo, authenticated by the
// shared token in BrevoFeedbackRequest; 404 without one.
Route::post('/api/mail-feedback/brevo', BrevoFeedbackController::class)
    ->middleware([Mount::apiMiddleware(), 'throttle:120,1'])
    ->name('mail-feedback.brevo');
