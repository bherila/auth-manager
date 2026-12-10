<?php

/*
| Embedded mode: Auth Manager installed as a Composer package inside a host application
| and mounted under a path prefix. Read only by EmbeddedServiceProvider; a standalone
| deployment loads this file but never enables it. See docs/embedded-mode.md.
*/

return [
    // Everything the provider serves is below this path. No leading or trailing slash.
    'prefix' => env('AUTH_MANAGER_EMBEDDED_PREFIX', 'auth'),

    // The provider's display name; the host's APP_NAME when unset.
    'name' => env('AUTH_MANAGER_EMBEDDED_NAME'),

    // Where the provider's home sends a signed-in member who is not an administrator, when
    // no default application applies: a root-relative path on the host, such as '/login'.
    // null keeps the provider's own launcher.
    'home' => env('AUTH_MANAGER_EMBEDDED_HOME'),

    // The issuer is AUTH_MANAGER_OAUTH_ISSUER, or APP_URL followed by the prefix.

    'database' => [
        // The connection the provider's tables live on; null for the host's default. A host
        // that defines database.connections.auth-manager itself replaces this pair.
        'connection' => env('AUTH_MANAGER_EMBEDDED_DB_CONNECTION'),
        'table_prefix' => env('AUTH_MANAGER_EMBEDDED_TABLE_PREFIX', 'auth_manager_'),
    ],

    'session' => [
        'cookie' => env('AUTH_MANAGER_EMBEDDED_SESSION_COOKIE', 'auth_manager_session'),
        // null for the host's session driver. The database driver uses the prefixed table.
        'driver' => env('AUTH_MANAGER_EMBEDDED_SESSION_DRIVER'),
        // Minutes; null for the host's session lifetime.
        'lifetime' => env('AUTH_MANAGER_EMBEDDED_SESSION_LIFETIME'),
    ],

    // Also publish RFC 8414 metadata at /.well-known/oauth-authorization-server/{prefix}: the
    // one path outside the prefix, which cannot collide with the host's own document.
    'well_known' => (bool) env('AUTH_MANAGER_EMBEDDED_WELL_KNOWN', true),

    // Passport's signing keys; null for storage/app/private/auth-manager/oauth.
    'keys_path' => env('AUTH_MANAGER_EMBEDDED_KEYS_PATH'),

    // Shared token Brevo's delivery webhook presents to POST /{prefix}/api/mail-feedback/brevo
    // (docs/mail-delivery.md). Unset: the endpoint answers 404. It concerns only the provider's own
    // mail; the host's other mail is the host's.
    'brevo_webhook_token' => env('BREVO_WEBHOOK_TOKEN'),

    // SNS topic ARNs (comma-separated) whose signed Amazon SES delivery events are accepted at
    // POST /{prefix}/api/mail-feedback/ses (docs/mail-delivery.md). Unset: the endpoint answers 404.
    'ses_feedback_topic_arns' => env('SES_FEEDBACK_TOPIC_ARNS'),

    // auth-manager:import-host-identities: moving the host's own local accounts into this
    // provider. Describes the host's tables; nothing here is read for any other purpose.
    // Defaults describe a host with a stock-shaped `users` table and auth-laravel passkeys.
    // See docs/host-identity-import.md.
    'host_import' => [
        // The host connection holding its accounts; null for the user model's connection,
        // or else the host's default. Must be the provider's physical database.
        'connection' => env('AUTH_MANAGER_HOST_IMPORT_CONNECTION'),
        // The host's account model, used only to find its table and connection; null for
        // auth.providers.users.model.
        'model' => env('AUTH_MANAGER_HOST_IMPORT_MODEL'),
        // The host's accounts table; null for the model's table.
        'table' => env('AUTH_MANAGER_HOST_IMPORT_TABLE'),
        // Host columns. id, name, email, password, provider and subject are required; set an
        // optional one to null when the host has no such column.
        'columns' => [
            'id' => 'id',
            'name' => 'name',
            'email' => 'email',
            'password' => 'password',
            // Optional: copied to the provider as is.
            'email_verified_at' => 'email_verified_at',
            // Optional: any non-empty value imports a disabled provider identity without a grant.
            'disabled' => 'is_disabled',
            // Optional: a soft-delete timestamp, copied; a deleted account is also disabled.
            'deleted_at' => 'deleted_at',
            // Optional: an unfinished local forced password change; such accounts are refused.
            'password_change_required' => 'force_change_pw',
            // The host's provider binding, written on import: (provider name, subject).
            'provider' => 'oauth_provider',
            'subject' => 'oauth_subject',
        ],
        // The host's ownership ledger (one row per imported account). The host creates it with
        // its own migration; see docs/host-identity-import.md for the schema.
        'ledger_table' => env('AUTH_MANAGER_HOST_IMPORT_LEDGER_TABLE', 'local_identity_migrations'),
        'passkeys' => [
            // The host's passkey table; null for the host's bherila-auth.passkeys.table,
            // false when the host has no local passkeys.
            'table' => env('AUTH_MANAGER_HOST_IMPORT_PASSKEYS_TABLE'),
            // Provider column => host column. Other columns with matching names are copied too.
            'columns' => [
                'id' => 'id',
                'user_id' => 'user_id',
                'credential_id' => 'credential_id',
                'credential_id_hash' => 'credential_id_hash',
                'public_key' => 'public_key',
                'counter' => 'counter',
                'rp_id' => 'rp_id',
                'transports' => 'transports',
            ],
        ],
        // Host configuration that must hold before anything is planned, key => exact value:
        // the host's own switch that keeps public sign-in staged for the provider. [] for none.
        'required_host_config' => ['auth.sign_in' => 'embedded'],
    ],

    // Per-file overrides merged over the provider's own configuration, keyed by file name:
    // auth-manager, branding, delegated-access, application-registry,
    // application-invitations, identity-deletion and bherila-auth.
    'config' => [],
];
