<?php

use BWH\AuthManager\Http\Middleware\EnforceAuthenticationRequest;
use BWH\AuthManager\Http\Middleware\ProviderChallengePolicy;
use BWH\AuthManager\Http\Middleware\RequireRecentPasskeyAuthentication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\Mount;

$issuer = (string) config('auth-manager.issuer');
$resource = (string) config('auth-manager.resource');
$oauthServerEnabled = (bool) config('auth-manager.oauth_server');
$dcrEnabled = (bool) config('auth-manager.dynamic_client_registration');
$introspectionEnabled = (bool) config('auth-manager.introspection');
$introspectionClientId = env('AUTH_MANAGER_INTROSPECTION_CLIENT_ID');
$introspectionSecretHash = env('AUTH_MANAGER_INTROSPECTION_SECRET_HASH');
$passportPath = trim((string) config('passport.path', 'oauth'), '/');
$oauthEndpointBase = rtrim($issuer, '/').($passportPath === '' ? '' : '/'.$passportPath);
// Embedded, the host's own auth-laravel settings may use the same variables for its
// URLs and users; the provider's are fixed below its prefix instead.
$embedded = Mount::embedded();
$appName = $embedded ? (string) (config('auth-manager-embedded.name') ?: config('app.name')) : env('APP_NAME', 'App');
$relatedOrigins = json_decode((string) env('WEBAUTHN_RELATED_ORIGINS', '{}'), true);

return [
    'routes' => [
        // These are the shared login, passkey, and account-protection routes;
        // they remain enabled for both deployments. OAuth issuance is gated
        // independently below.
        'enabled' => true,
        'prefix' => 'api',
        'middleware' => [Mount::webMiddleware(), ProviderChallengePolicy::class, RequireRecentPasskeyAuthentication::class],
        'passkeys' => true,
        'password_resets' => false,
        'change_password' => false,
        'confirm_password' => true,
        'two_factor' => true,
    ],

    'migrations' => [
        'drop_tables_on_rollback' => false,
    ],

    // Rate limits, login throttling and audit rows key on the client address. Every standalone
    // deployment sits behind Cloudflare and its origin also answers direct connections, so a
    // forwarded address counts only from Cloudflare (TRUSTED_PROXIES, default "cloudflare").
    // Embedded, the proxies are the host's.
    'trusted_proxies' => [
        'apply' => ! $embedded,
        'trusted' => env('TRUSTED_PROXIES', 'cloudflare'),
        // Null uses the ranges shipped with the package.
        'cloudflare' => null,
    ],

    'audit' => [
        'driver' => env('BHERILA_AUTH_AUDIT_DRIVER', 'database'),
        'table' => 'auth_audit_log',
        'routes_enabled' => env('BHERILA_AUTH_AUDIT_ROUTES', false),
        'retention_days' => env('BHERILA_AUTH_AUDIT_RETENTION_DAYS'),
        // Off until set (docs/audit-log.md).
        'anonymize_after_days' => env('BHERILA_AUTH_AUDIT_ANONYMIZE_AFTER_DAYS'),
        'anonymize_metadata_keys' => ['impersonation.actor_name', 'attempt_ip_address'],
        'admin_ability' => env('BHERILA_AUTH_AUDIT_ADMIN_ABILITY'),
    ],

    'throttle' => [
        // Brute-force lockout backed by auth_audit_log rows. On by default; override per-env.
        'enabled' => env('BHERILA_AUTH_THROTTLE_ENABLED', true),
        'max_attempts' => env('BHERILA_AUTH_THROTTLE_MAX_ATTEMPTS', 5),
        'decay_minutes' => env('BHERILA_AUTH_THROTTLE_DECAY_MINUTES', 15),
        // email, ip, or email_ip. Invalid values fall back to email_ip.
        'key' => env('BHERILA_AUTH_THROTTLE_KEY', 'email_ip'),
        'record_blocked' => env('BHERILA_AUTH_THROTTLE_RECORD_BLOCKED', true),
    ],

    'password_resets' => [
        'reset_url' => $embedded
            ? rtrim((string) config('app.url'), '/').Mount::path('/reset-password/{token}').'?email={email}'
            : env('BHERILA_AUTH_PASSWORD_RESET_URL', env('APP_URL', '').'/reset-password/{token}?email={email}'),
        'request_url' => $embedded ? Mount::path('/forgot-password') : env('BHERILA_AUTH_PASSWORD_REQUEST_URL', '/forgot-password'),
        'redirect_after_reset' => $embedded ? Mount::path('/') : env('BHERILA_AUTH_PASSWORD_RESET_REDIRECT', '/'),
        // The library's reset routes are off here (routes.password_resets); the provider's own
        // reset never signs anyone in, and this says the same should they ever be served.
        'sign_in_after_reset' => false,
        'mail_subject' => env('BHERILA_AUTH_PASSWORD_RESET_MAIL_SUBJECT', 'Reset your :app password'),
        'notice_subject' => env('BHERILA_AUTH_PASSWORD_NOTICE_MAIL_SUBJECT', 'Your :app password was changed'),
        'verify_email_on_reset' => false,
    ],

    'two_factor' => [
        // EmbeddedConfig assigns the provider's reserved namespace in its overlay.
        'route_name_prefix' => 'bherila-auth.two-factor.',
        'table' => 'auth_two_factor_attempts',
        'protected_storage' => true,
        'expires_minutes' => 15,
        'max_wrong_codes' => 5,
        'allow_test_code' => env('BHERILA_AUTH_ALLOW_TEST_2FA_CODE', false),
        'test_code_environments' => ['local', 'testing'],
        'test_code' => '999999',
        'mail_subject' => env('BHERILA_AUTH_TWO_FACTOR_MAIL_SUBJECT', 'Verify your login - :app'),
        'login_url' => $embedded ? Mount::path('/login') : env('BHERILA_AUTH_LOGIN_URL', '/login'),
        'session_user_key' => 'bherila_auth_2fa_user_id',
        'session_remember_key' => 'bherila_auth_2fa_remember',
    ],

    'passkeys' => [
        'table' => 'webauthn_credentials',
        'require_password_confirmation' => true,
        // The provider owns the post-reset prompt and its return destination.
        'offer_after_password_reset' => false,
        'rp_name' => env('WEBAUTHN_RP_NAME', $appName),
        // Must be declared here, not only in the package default: mergeConfigFrom is a
        // shallow merge, so this file's `passkeys` array replaces the package's entirely.
        // A key present only upstream silently resolves to null.
        'rp_id' => env('WEBAUTHN_RP_ID'),
        'allowed_origins' => array_filter(array_map('trim', explode(',', env('WEBAUTHN_ALLOWED_ORIGINS', '')))),
        'related_origins' => is_array($relatedOrigins) ? $relatedOrigins : [],
        'timeout' => 60000,
        'resident_key' => env('WEBAUTHN_RESIDENT_KEY', 'preferred'),
        'user_verification' => env('WEBAUTHN_USER_VERIFICATION', 'preferred'),
    ],

    // OAuth issuance is profile-aware. Legacy identity credentials remain
    // unbound; resource-profile credentials are pinned to its configured API.
    'oauth_server' => [
        'authentication_context' => [
            'acr_values_supported' => EnforceAuthenticationRequest::supportedValues(),
            'prompt_values_supported' => ['login'],
        ],
        // Opt in after migrating Passport's connection (auth-laravel docs/oauth-credential-revocation.md).
        'revocation' => ['enabled' => false],
        // These require separate schema/adoption work; a package bump enables neither.
        'refresh_token_reuse' => ['enabled' => false],
        'enabled' => $oauthServerEnabled,
        'issuer' => $issuer,
        'resource' => $resource,
        'authorization_endpoint' => $oauthEndpointBase.'/authorize',
        'token_endpoint' => $oauthEndpointBase.'/token',
        'registration_endpoint' => $dcrEnabled ? $oauthEndpointBase.'/register' : null,
        'scopes' => config('auth-manager.scopes'),
        'protected_resource_scopes' => config('auth-manager.resource_required_scopes'),
        // Passport accepts public requests and the confidential client-secret
        // methods below. DCR remains public-only because its controller
        // separately requires `none` before registering a client.
        'token_endpoint_auth_methods' => ['none', 'client_secret_basic', 'client_secret_post'],
        'protected_resource_metadata_url' => null,
        'auth_code_resource_column' => 'resource_uri',
        'resource_column' => 'resource_uri',
        'refresh_token_resource_column' => 'resource_uri',
        // Every authorization/consent route installs the response middleware.
        'authorization_response_issuer' => ['enabled' => true],
        'resource_required_scope' => null,
        'resource_required_scopes' => config('auth-manager.resource_required_scopes'),
        // Off: this provider issues resource-bound credentials only to clients that name the resource.
        'assume_omitted_resource' => (bool) env('OAUTH_ASSUME_OMITTED_RESOURCE', false),
        'dynamic_clients' => [
            'enabled' => $dcrEnabled,
            'required_columns' => ['dynamically_registered_at', 'scopes'],
            'registered_at_column' => 'dynamically_registered_at',
            'last_used_at_column' => 'last_used_at',
            'scopes_column' => 'scopes',
            'enforce_registered_scopes' => true,
            'retention_days' => (int) env('OAUTH_DYNAMIC_CLIENT_RETENTION_DAYS', 30),
        ],
        'client_metadata_documents' => [
            'enabled' => false,
            'allowed' => [],
            'trusted' => [],
            'allowed_ports' => [],
            'max_bytes' => 5120,
            'connect_timeout_ms' => 2000,
            'timeout_ms' => 5000,
            'cache' => [
                'store' => null,
                'prefix' => 'oauth-client-metadata:',
                'min_ttl_seconds' => 300,
                'max_ttl_seconds' => 86400,
                'default_ttl_seconds' => 3600,
                'negative_ttl_seconds' => 60,
            ],
            'rate_limit' => [
                'per_host_per_minute' => 10,
                'global_per_minute' => 60,
            ],
            'user_agent' => 'bherila-auth-client-metadata/1',
            'show_logos' => true,
        ],
        // A person's own API tokens and OAuth apps (OAuth\Credentials). Opt-in;
        // routes are session routes under `prefix` with `middleware`.
        'credentials' => [
            'enabled' => false,
            'prefix' => 'account/api-credentials',
            'middleware' => ['web', 'auth'],
            // ISO-8601 durations offered for personal API tokens, e.g. PT4H for a
            // short quick-setup token.
            'token_lifetimes' => ['P30D', 'P90D', 'P365D'],
            'token_name_prefix' => 'api-token: ',
            'personal_client_name' => 'Personal access tokens',
            'personal_token_connection_scopes' => [],
            'personal_token_connection_max_lifetime' => 'P30D',
            // Null uses the api guard's provider.
            'provider' => null,
            // Null: the signed-in user owns credentials. Set a model class (over the
            // same table, using HasApiTokens) when the API guard loads another model.
            'owner_model' => null,
            // Scopes never offered to a credential, beyond the MCP-connection scopes.
            'excluded_scopes' => [],
            // Package defaults: personal API tokens carry no MCP-connection scope.
            'personal_token_connection_scopes' => [],
            'personal_token_connection_max_lifetime' => 'P30D',
        ],
        'authorization_state' => [
            'cache_prefix' => 'oauth-resource:',
            'ttl_seconds' => null,
        ],
        'consent' => [
            'app_name' => $embedded ? $appName : env('APP_NAME', 'Application'),
            'heading' => 'Connect :client to :app?',
            'intro' => 'This application is requesting access to your :app account.',
            'identity' => true,
            'trust_warning' => 'Only continue if you recognize and trust this application. You can disconnect it later.',
            // The sentence the agent consent page uses, so both read alike and share its translations.
            'dynamic_client_warning' => 'This client registered itself automatically and chose its own name. Allow access only if you recognize where it sends you back:',
            'client_metadata_unverified_label' => 'Unverified application',
            'client_metadata_trusted_label' => 'Recognized application',
            'client_metadata_warning' => 'This application describes itself in a document published by :host. :app has not verified who runs it. After approval, your browser returns to:',
            'client_metadata_trusted_notice' => 'This application describes itself in a document published by :host. After approval, your browser returns to:',
            'policy_notice' => 'Your current permissions still apply to every request.',
            'approve_label' => 'Authorize',
            'deny_label' => 'Cancel',
            // Granting less than an application asked for stays off.
            'choose_access' => false,
            'choose_access_heading' => 'What may :client do?',
            'everything_label' => 'Everything it asked for',
            'ungrouped_label' => 'Other permissions',
            'sensitive_notice' => 'These permissions allow sensitive actions. Only approve them if you need them.',
        ],
        'introspection' => [
            'enabled' => $introspectionEnabled,
            // This list intentionally contains only password_hash() output. The
            // plaintext resource-server secret is never an application setting.
            'clients' => $introspectionEnabled
                && is_string($introspectionClientId) && $introspectionClientId !== ''
                && is_string($introspectionSecretHash) && $introspectionSecretHash !== ''
                ? [[
                    'id' => $introspectionClientId,
                    'secret_hash' => $introspectionSecretHash,
                    'resource' => $resource,
                ]]
                : [],
        ],
    ],

    'users' => [
        'model' => $embedded ? User::class : config('auth.providers.users.model', User::class),
        'name_attribute' => 'name',
        'email_attribute' => 'email',
        'force_change_password_attribute' => null,
    ],
];
