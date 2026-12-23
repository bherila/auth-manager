<?php

use BWH\AuthManager\Http\Controllers\BrevoFeedbackController;
use BWH\AuthManager\Http\Controllers\SesFeedbackController;
use BWH\AuthManager\Support\Mount;
use Illuminate\Support\Facades\Route;

// Delivery feedback from the mail provider (docs/mail-delivery.md). Embedded, it sits under the mount
// prefix and, like every embedded route, runs in the provider's database context; it matches only the
// provider's own recorded messages. No session or CSRF: the caller is Brevo, authenticated by the
// shared token in BrevoFeedbackRequest, or Amazon SNS, authenticated by its message signature and the
// topic allow-list in SesFeedbackRequest; each answers 404 while unconfigured.
Route::post('/api/mail-feedback/brevo', BrevoFeedbackController::class)
    ->middleware([Mount::apiMiddleware(), 'throttle:120,1,auth-manager.mail-feedback.brevo'])
    ->name('mail-feedback.brevo');

Route::post('/api/mail-feedback/ses', SesFeedbackController::class)
    ->middleware([Mount::apiMiddleware(), 'throttle:120,1,auth-manager.mail-feedback.ses'])
    ->name('mail-feedback.ses');
