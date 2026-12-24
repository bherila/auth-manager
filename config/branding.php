<?php

// The site color a deploy job writes into the release it uploads (docs/deployment-branding.md).
$deployedAccent = dirname(__DIR__).'/bootstrap/site-accent';

return [
    'enabled' => (bool) env('AUTH_BRANDING_ENABLED', false),
    'logo_light' => env('AUTH_BRANDING_LOGO_LIGHT'),
    'logo_dark' => env('AUTH_BRANDING_LOGO_DARK'),
    'favicon' => env('AUTH_BRANDING_FAVICON'),
    'stylesheet' => env('AUTH_BRANDING_STYLESHEET'),
    // The logo artwork already spells out the application name (a wordmark), so the name is
    // carried as the logo's alt text instead of being printed again beside it.
    'logo_includes_name' => (bool) env('AUTH_BRANDING_LOGO_INCLUDES_NAME', false),
    // The color of the top bar, sidebar and headings on signed-in pages: ocean, forest, amber,
    // rust, plum, rose or mono. Unset or unknown is amber. It applies without 'enabled' too.
    'accent' => env('AUTH_BRANDING_ACCENT') ?: (is_file($deployedAccent) ? trim((string) file_get_contents($deployedAccent)) : null),
    // Theme colours as raw HSL triples ('240 5.9% 10%'), keyed by theme token, for each
    // colour scheme. Configuration only, for a host that sets the provider's colours without
    // serving a stylesheet; the stylesheet, when set, still loads after them.
    'colors' => [
        'light' => [],
        'dark' => [],
    ],
];
