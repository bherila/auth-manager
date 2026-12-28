<?php

use BWH\AuthManager\Services\ApiAuthorization\ApiCatalog;
use BWH\AuthManager\Services\ApiAuthorization\ApiIntrospectionCredentials;
use BWH\AuthManager\Support\AuthManagerProfile;
use BWH\AuthManager\Support\Mount;
use BWH\AuthManager\Support\TestLoginAddresses;

$profile = AuthManagerProfile::fromEnvironment();
// The deploy puts the catalog it reviewed inside the release (docs/deployment-engine.md), so the
// two are activated, rolled back and rebuilt together.
$deployedCatalog = dirname(__DIR__).'/bootstrap/api-catalog.json';
// Embedded in a host application (docs/embedded-mode.md), nothing defaults to a deployment
// of this repository: the issuer is the mount URL, and there is no shared theme cookie.
$embedded = Mount::embedded();
$issuer = AuthManagerProfile::validatedIssuerUrl(
    env('AUTH_MANAGER_OAUTH_ISSUER', $embedded
        ? rtrim((string) config('app.url'), '/').Mount::path('/')
        : $profile->defaultIssuer()),
    'AUTH_MANAGER_OAUTH_ISSUER',
    $embedded ? Mount::path('/') : null,
);
$resource = AuthManagerProfile::validatedAbsoluteUrl(
    env('AUTH_MANAGER_OAUTH_RESOURCE', $embedded && $profile->defaultResource() !== null
        ? $issuer.'/api/v1'
        : $profile->defaultResource()),
    'AUTH_MANAGER_OAUTH_RESOURCE',
);
$themeCookieDomain = AuthManagerProfile::validatedThemeCookieDomain(
    env('AUTH_MANAGER_THEME_COOKIE_DOMAIN', $embedded ? null : $profile->defaultThemeCookieDomain()),
);
$themeHosts = AuthManagerProfile::validatedThemeAllowedHosts(array_values(array_filter(array_map(
    'trim',
    explode(',', (string) env('AUTH_MANAGER_THEME_ALLOWED_HOSTS', $embedded ? '' : implode(',', $profile->defaultThemeAllowedHosts()))),
), static fn (string $host): bool => $host !== '')), $themeCookieDomain);

$passwordMinLength = filter_var(env('AUTH_MANAGER_PASSWORD_MIN_LENGTH', 12), FILTER_VALIDATE_INT, [
    'options' => ['min_range' => 8, 'max_range' => 72],
]);
if ($passwordMinLength === false) {
    throw new InvalidArgumentException('AUTH_MANAGER_PASSWORD_MIN_LENGTH must be an integer from 8 to 72.');
}

// Refused rather than read as false: a mistyped value must not quietly turn a sign-in control off.
$signInSetting = static function (string $name, bool $default): bool {
    $value = filter_var(env($name, $default), FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
    if ($value === null) {
        throw new InvalidArgumentException("{$name} must be true or false.");
    }

    return $value;
};

$trustedDeviceDays = filter_var(env('AUTH_MANAGER_TRUSTED_DEVICE_DAYS', 30), FILTER_VALIDATE_INT, [
    'options' => ['min_range' => 1, 'max_range' => 365],
]);
if ($trustedDeviceDays === false) {
    throw new InvalidArgumentException('AUTH_MANAGER_TRUSTED_DEVICE_DAYS must be an integer from 1 to 365.');
}

$testLoginHours = filter_var(env('AUTH_MANAGER_TEST_LOGIN_MAX_HOURS', 24), FILTER_VALIDATE_INT, [
    'options' => ['min_range' => 1, 'max_range' => 168],
]);
if ($testLoginHours === false) {
    throw new InvalidArgumentException('AUTH_MANAGER_TEST_LOGIN_MAX_HOURS must be an integer from 1 to 168.');
}

// Raised by the operator after restoring the database from a backup (docs/recovery.md). Sent to
// relying applications with every identity, so a consumer can tell that the provider's state was
// rolled back and stop trusting sessions it established before.
$recoveryEpoch = filter_var(env('AUTH_MANAGER_RECOVERY_EPOCH', 1), FILTER_VALIDATE_INT, [
    'options' => ['min_range' => 1],
]);
if ($recoveryEpoch === false) {
    throw new InvalidArgumentException('AUTH_MANAGER_RECOVERY_EPOCH must be a positive integer.');
}
$highWaterPath = env('AUTH_MANAGER_RECOVERY_HIGH_WATER_PATH', storage_path('app/private/auth-manager/recovery-high-water.json'));
if (! is_string($highWaterPath) || $highWaterPath === '' || preg_match('#^(/|[A-Za-z]:[\\\\/])#', $highWaterPath) !== 1) {
    throw new InvalidArgumentException('AUTH_MANAGER_RECOVERY_HIGH_WATER_PATH must be an absolute file path.');
}
$auditExportDisk = env('AUTH_MANAGER_AUDIT_EXPORT_DISK');
if ($auditExportDisk !== null && $auditExportDisk !== '' && (! is_string($auditExportDisk) || preg_match('/^[A-Za-z0-9._-]+$/', $auditExportDisk) !== 1)) {
    throw new InvalidArgumentException('AUTH_MANAGER_AUDIT_EXPORT_DISK must be the name of a filesystem disk.');
}
$auditExportPrefix = env('AUTH_MANAGER_AUDIT_EXPORT_PREFIX', 'audit');
if (! is_string($auditExportPrefix) || preg_match('#^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$#', $auditExportPrefix) !== 1) {
    throw new InvalidArgumentException('AUTH_MANAGER_AUDIT_EXPORT_PREFIX must be a relative path of letters, digits, dots, dashes and underscores.');
}
$auditExportBatch = filter_var(env('AUTH_MANAGER_AUDIT_EXPORT_BATCH_SIZE', 5000), FILTER_VALIDATE_INT, [
    'options' => ['min_range' => 1, 'max_range' => 50000],
]);
if ($auditExportBatch === false) {
    throw new InvalidArgumentException('AUTH_MANAGER_AUDIT_EXPORT_BATCH_SIZE must be an integer from 1 to 50000.');
}
$auditExportState = env('AUTH_MANAGER_AUDIT_EXPORT_STATE_PATH', storage_path('app/private/auth-manager/audit-export-state.json'));
if (! is_string($auditExportState) || $auditExportState === '' || preg_match('#^(/|[A-Za-z]:[\\\\/])#', $auditExportState) !== 1) {
    throw new InvalidArgumentException('AUTH_MANAGER_AUDIT_EXPORT_STATE_PATH must be an absolute file path.');
}

// Provider-issued "view as" (docs/impersonation.md). Off for every application unless listed.
$impersonationMinutes = filter_var(env('AUTH_MANAGER_IMPERSONATION_MINUTES', 15), FILTER_VALIDATE_INT, [
    'options' => ['min_range' => 1, 'max_range' => 60],
]);
if ($impersonationMinutes === false) {
    throw new InvalidArgumentException('AUTH_MANAGER_IMPERSONATION_MINUTES must be an integer from 1 to 60.');
}

// Identity federation (docs/federation.md): limits the administrator screens cannot exceed.
// Issuers an upstream provider may have, comma-separated and compared exactly. Embedded, the list is
// mandatory: an empty list permits no upstream at all.
$federationIssuers = [];
foreach (array_filter(array_map('trim', explode(',', (string) env('AUTH_MANAGER_FEDERATION_ISSUERS', ''))), static fn (string $issuer): bool => $issuer !== '') as $federationIssuer) {
    AuthManagerProfile::validatedAbsoluteUrl($federationIssuer, 'AUTH_MANAGER_FEDERATION_ISSUERS');
    if (str_ends_with($federationIssuer, '/')) {
        throw new InvalidArgumentException('AUTH_MANAGER_FEDERATION_ISSUERS entries must not end in a slash.');
    }
    $federationIssuers[] = $federationIssuer;
}
// Client secrets for upstream providers, by reference. A provider stores only a reference name;
// the secret is read from AUTH_MANAGER_FEDERATION_SECRET_<NAME> (upper case, dashes as
// underscores) for each name listed here, and from nowhere else.
$federationSecrets = [];
foreach (array_filter(array_map('trim', explode(',', (string) env('AUTH_MANAGER_FEDERATION_SECRET_REFERENCES', ''))), static fn (string $name): bool => $name !== '') as $secretReference) {
    if (preg_match('/\A[a-z][a-z0-9-]{0,62}\z/', $secretReference) !== 1) {
        throw new InvalidArgumentException('AUTH_MANAGER_FEDERATION_SECRET_REFERENCES must list names of lowercase letters, digits and dashes.');
    }
    $secretVariable = 'AUTH_MANAGER_FEDERATION_SECRET_'.strtoupper(str_replace('-', '_', $secretReference));
    $secretValue = env($secretVariable);
    if (! is_string($secretValue) || $secretValue === '') {
        throw new InvalidArgumentException("{$secretVariable} must be set for the listed secret reference.");
    }
    $federationSecrets[$secretReference] = $secretValue;
}

return [
    'password_min_length' => $passwordMinLength,
    // New accounts get a random ULID as their subject instead of their id (docs/identity-subjects.md).
    // Turn on only once every application signing in through this instance accepts non-numeric
    // subjects. Existing accounts keep theirs either way.
    'subjects' => [
        'opaque' => $signInSetting('AUTH_MANAGER_OPAQUE_SUBJECTS', false),
    ],
    'recovery' => [
        'epoch' => $recoveryEpoch,
        // Answer identity status with a retryable 503 while the database is behind the highest
        // audit record this instance has seen, until the operator raises the epoch.
        'high_water_guard' => $signInSetting('AUTH_MANAGER_RECOVERY_HIGH_WATER_GUARD', true),
        // Must survive a database restore: never inside the database or anything restored with it.
        'high_water_path' => $highWaterPath,
        // The hourly off-box copy of the audit log that step 4 of a restore reads (docs/recovery.md):
        // append-only objects on this filesystem disk, ideally an S3 bucket with Object Lock in
        // another account. Unset, the export refuses and is not scheduled.
        'audit_export' => [
            'disk' => $auditExportDisk === '' ? null : $auditExportDisk,
            'prefix' => $auditExportPrefix,
            'batch_size' => $auditExportBatch,
            // Where to resume when the destination lists nothing; the destination itself decides otherwise.
            'state_path' => $auditExportState,
        ],
    ],
    'test_logins' => [
        'ticket_clients' => array_values(array_filter(array_map('trim', explode(',', (string) env('AUTH_MANAGER_TEST_LOGIN_TICKET_CLIENTS', ''))))),
        'allowed_domains' => TestLoginAddresses::configuredDomains((string) env('AUTH_MANAGER_TEST_LOGIN_DOMAINS', '')),
        'max_lifetime_hours' => $testLoginHours,
    ],
    'management_agent' => $signInSetting('AUTH_MANAGER_MANAGEMENT_AGENT_ENABLED', false),
    'sign_in' => [
        'code_after_password' => $signInSetting('AUTH_MANAGER_REQUIRE_CODE_AFTER_PASSWORD', false),
        'code_only' => $signInSetting('AUTH_MANAGER_ALLOW_CODE_ONLY_SIGN_IN', true),
        // Wrong typed codes an account may take across all its code-only challenges before typed
        // codes stop being accepted for it; the emailed link keeps working (docs/account-security.md).
        'code_only_wrong_codes' => ['hour' => 10, 'day' => 30],
        'passwordless' => $signInSetting('AUTH_MANAGER_ALLOW_PASSWORDLESS', false),
        'verified_password_change' => $signInSetting('AUTH_MANAGER_ALLOW_VERIFIED_PASSWORD_CHANGE', false),
        'password_reset' => $signInSetting('AUTH_MANAGER_ALLOW_PASSWORD_RESET', false),
        'trusted_devices' => $signInSetting('AUTH_MANAGER_ALLOW_TRUSTED_DEVICES', false),
        'trusted_device_days' => $trustedDeviceDays,
        // How long a sign-in counts as fresh for administration, delegated access, view as and
        // credential changes (docs/account-security.md, "Signing in again"). Clamped to 5-30.
        'fresh_minutes' => min(30, max(5, (int) env('AUTH_MANAGER_FRESH_SIGN_IN_MINUTES', 15))),
    ],
    // Identity-status and tombstone reads by relying applications. Every consumer behind one
    // egress IP shares the per-IP budget, so it only bounds unauthenticated traffic; each
    // authenticated client then has its own budget per operation, so one busy or broken
    // consumer cannot starve another's status checks.
    'reconciliation' => [
        'icon_uploads_per_client_per_minute' => 6,
        'artwork_per_client_per_minute' => 120,
        // Operator-approved static clients may learn current provider authority.
        // This conveys a provider fact, never an application permission.
        'provider_authority_clients' => array_values(array_filter(array_map('trim', explode(',', (string) env('AUTH_MANAGER_PROVIDER_AUTHORITY_CLIENTS', ''))))),
        'per_ip_per_minute' => max(1, (int) env('AUTH_MANAGER_RECONCILIATION_PER_IP_PER_MINUTE', 600)),
        'status_per_client_per_minute' => max(1, (int) env('AUTH_MANAGER_RECONCILIATION_STATUS_PER_CLIENT_PER_MINUTE', 300)),
        'tombstones_per_client_per_minute' => max(1, (int) env('AUTH_MANAGER_RECONCILIATION_TOMBSTONES_PER_CLIENT_PER_MINUTE', 120)),
        'admissions_per_client_per_minute' => max(1, (int) env('AUTH_MANAGER_RECONCILIATION_ADMISSIONS_PER_CLIENT_PER_MINUTE', 60)),
        // Profile refresh between sign-ins (docs/identity-profile-refresh.md): reads per client a
        // minute, and how long after the sign-in a login's credential still works. 0 days turns
        // the credential off: none is issued and any presented is refused.
        'profile_per_client_per_minute' => max(1, (int) env('AUTH_MANAGER_RECONCILIATION_PROFILE_PER_CLIENT_PER_MINUTE', 120)),
        'profile_refresh_days' => min(90, max(0, (int) env('AUTH_MANAGER_PROFILE_REFRESH_DAYS', 30))),
    ],
    // Who is mailed when an account owner reports an emailed sign-in code as not theirs
    // (docs/account-security.md). Comma-separated addresses; empty mails nobody.
    'security_alerts' => [
        'recipients' => array_values(array_filter(
            array_map('trim', explode(',', (string) env('AUTH_MANAGER_SECURITY_ALERT_EMAILS', ''))),
            static fn (string $address): bool => filter_var($address, FILTER_VALIDATE_EMAIL) !== false,
        )),
    ],
    // Entering invite codes at /codes (docs/application-access-lists.md): attempts per client IP
    // per hour, on top of five a minute.
    'invite_codes' => [
        'per_ip_per_hour' => max(1, (int) env('AUTH_MANAGER_INVITE_CODES_PER_IP_PER_HOUR', 20)),
        // Using live personal links, which cannot be guessed: guests at one venue share an address.
        'links_per_ip_per_hour' => max(1, (int) env('AUTH_MANAGER_INVITE_LINKS_PER_IP_PER_HOUR', 300)),
    ],
    'sign_up' => [
        'per_ip_per_hour' => max(1, (int) env('AUTH_MANAGER_SIGN_UP_PER_IP_PER_HOUR', 20)),
    ],
    // Provider-issued "view as" sign-ins for relying applications (docs/impersonation.md). An
    // application is reachable only when its registry key is listed; the actor also needs the
    // `impersonate:<key>` role, which nothing else implies.
    'impersonation' => [
        'applications' => array_values(array_filter(array_map('trim', explode(',', (string) env('AUTH_MANAGER_IMPERSONATION_APPLICATIONS', ''))))),
        'minutes' => $impersonationMinutes,
        'allow_admin_targets' => $signInSetting('AUTH_MANAGER_IMPERSONATION_ALLOW_ADMIN_TARGETS', false),
        'notify_target' => $signInSetting('AUTH_MANAGER_IMPERSONATION_NOTIFY_TARGET', true),
    ],
    // Identity federation (docs/federation.md). Off: the provider and rule screens are read-only,
    // every federation write answers 404, and sign-in is unchanged.
    'federation' => [
        'enabled' => $signInSetting('AUTH_MANAGER_FEDERATION_ENABLED', false),
        // Enable only after relying applications check the authentication context.
        'website_recovery' => $signInSetting('AUTH_MANAGER_FEDERATION_WEBSITE_RECOVERY', false),
        // Whether a rule may link a Google Workspace identity to the account that holds its address.
        'automatic_linking' => $signInSetting('AUTH_MANAGER_FEDERATION_AUTOMATIC_LINKING', false),
        'allowed_issuers' => $federationIssuers,
        'client_secrets' => $federationSecrets,
    ],
    'profile' => $profile->value,
    'application_registration' => [
        // Applications whose sign-up page is open (docs/application-registration.md); off by default.
        'applications' => array_values(array_filter(array_map('trim', explode(',', (string) env('AUTH_MANAGER_APPLICATION_REGISTRATION', ''))))),
    ],
    'issuer' => $issuer,
    'api_agents' => $signInSetting('AUTH_MANAGER_API_AGENTS', false),
    // AUTH_MANAGER_APIS_DISABLED is a kill switch: comma-separated API keys, refused until removed.
    'api_catalog' => ApiCatalog::switchOff(ApiCatalog::load(
        $issuer, env('AUTH_MANAGER_API_CATALOG') ?? (is_file($deployedCatalog) ? $deployedCatalog : null), env('AUTH_MANAGER_API_CATALOG_JSON'),
        $profile === AuthManagerProfile::ResourceServer ? $resource : null,
    ), env('AUTH_MANAGER_APIS_DISABLED')),
    // One introspection credential per API, JSON keyed by client ID: {"api", "secret_sha256"}.
    // Create entries with `auth-manager:apis:introspection-credential`; never put them in the catalog.
    'api_introspection' => [
        'credentials' => ApiIntrospectionCredentials::load(env('AUTH_MANAGER_API_INTROSPECTION_CREDENTIALS')),
        'per_minute' => (int) env('AUTH_MANAGER_API_INTROSPECTION_PER_MINUTE', 600),
    ],
    // Applications that decide who may use their APIs (`user_access: application`).
    'api_eligibility' => [
        // Keeps an allowance for 60 seconds, for refreshes only. A dedicated Redis store, never
        // `database` or `file`, and not the limiter's store; unset means every refresh asks.
        'cache_store' => env('AUTH_MANAGER_API_CACHE_STORE') ?: null,
        'per_minute' => (int) env('AUTH_MANAGER_API_ELIGIBILITY_PER_MINUTE', 600),
    ],
    // Comma-separated client fingerprints refused at registration, copied from the API clients page.
    // Read by ClientFingerprint, which ignores an entry that isn't one.
    'api_denied_clients' => (string) env('AUTH_MANAGER_API_DENIED_CLIENTS', ''),
    'resource' => $resource,
    'scopes' => $profile->scopes(),
    'resource_required_scopes' => $profile->resourceRequiredScopes(),
    // Opt in after identity clients accept the RFC 9207 iss parameter on success and denial.
    'identity_response_issuer' => $profile === AuthManagerProfile::Identity && $signInSetting('AUTH_MANAGER_IDENTITY_RESPONSE_ISSUER', false),
    'oauth_server' => $profile === AuthManagerProfile::ResourceServer,
    'dynamic_client_registration' => $profile === AuthManagerProfile::ResourceServer,
    'introspection' => $profile === AuthManagerProfile::ResourceServer,
    'theme' => [
        'cookie_domain' => $themeCookieDomain,
        'allowed_hosts' => $themeHosts,
    ],
    // docs/localization.md. The language for a visitor whose browser asks for none of ours, and for
    // the operator's own email; and the domain the chosen one is shared on, the theme's by default.
    'language' => [
        'default' => $embedded ? config('app.locale', 'en') : env('APP_LOCALE', 'en'),
        'cookie_domain' => AuthManagerProfile::validatedThemeCookieDomain(
            env('AUTH_MANAGER_LANGUAGE_COOKIE_DOMAIN', $themeCookieDomain), 'AUTH_MANAGER_LANGUAGE_COOKIE_DOMAIN',
        ),
    ],
];
