<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Requests\BrevoFeedbackRequest;
use BWH\AuthManager\Services\Mail\BrevoFeedback;
use Illuminate\Http\JsonResponse;

/**
 * Brevo's delivery events for the mail this provider sent (docs/mail-delivery.md). Always 200 once
 * authenticated: Brevo redelivers a whole batch on any error, and an event this provider ignores or
 * a message it never sent is not one. The counts say nothing about which messages or addresses.
 */
final class BrevoFeedbackController
{
    public function __invoke(BrevoFeedbackRequest $request, BrevoFeedback $feedback): JsonResponse
    {
        return response()->json(['status' => 'ok', ...$feedback->process($request->events())]);
    }
}
