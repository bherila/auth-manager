<?php

use BWH\AuthManager\Http\Controllers\BrevoFeedbackController;
use Illuminate\Support\Facades\Route;

// Delivery feedback from the mail provider (docs/mail-delivery.md). Standalone only: embedded, the
// provider sends through the host's mailers, whose feedback is the host's. No session or CSRF: the
// caller is Brevo, authenticated by the shared token in BrevoFeedbackRequest; 404 without one.
Route::post('/api/mail-feedback/brevo', BrevoFeedbackController::class)
    ->middleware(['api', 'throttle:120,1'])
    ->name('mail-feedback.brevo');
