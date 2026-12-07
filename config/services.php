<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Third Party Services
    |--------------------------------------------------------------------------
    |
    | This file is for storing the credentials for third party services such
    | as Resend, Postmark, AWS, and more. This file provides the de facto
    | location for this type of information, allowing packages to have
    | a conventional file to locate the various service credentials.
    |
    */

    'postmark' => [
        'key' => env('POSTMARK_API_KEY'),
    ],

    'resend' => [
        'key' => env('RESEND_API_KEY'),
    ],

    'ses' => [
        'key' => env('AWS_ACCESS_KEY_ID'),
        'secret' => env('AWS_SECRET_ACCESS_KEY'),
        'region' => env('AWS_DEFAULT_REGION', 'us-east-1'),
    ],

    'brevo' => [
        // Symfony mailer DSN for the Brevo API transport, e.g. brevo+api://KEY@default.
        'dsn' => env('MAILER_DSN'),
        // Shared token Brevo's delivery webhook presents (docs/mail-delivery.md). Unset: no endpoint.
        'webhook_token' => env('BREVO_WEBHOOK_TOKEN'),
    ],

    // Amazon SES delivery feedback through SNS (docs/mail-delivery.md): the SNS topic ARNs whose
    // signed messages are accepted, comma-separated. Unset: no endpoint. Kept out of `ses`, whose
    // keys Laravel's SES mailer passes to the AWS client.
    'ses_feedback' => [
        'topic_arns' => env('SES_FEEDBACK_TOPIC_ARNS'),
    ],

    'slack' => [
        'notifications' => [
            'bot_user_oauth_token' => env('SLACK_BOT_USER_OAUTH_TOKEN'),
            'channel' => env('SLACK_BOT_USER_DEFAULT_CHANNEL'),
        ],
    ],

];
