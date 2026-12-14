<?php

return [
    // Private operator opt-in. Only mapped static clients of these applications may publish.
    'icon_publishers' => array_values(array_filter(array_map('trim', explode(',', (string) env('AUTH_MANAGER_ICON_PUBLISHERS', ''))))),
    // Administrators may look up an application's icon on its own site (public HTTPS addresses only).
    'icon_lookup' => (bool) env('AUTH_MANAGER_ICON_LOOKUP', true),
    // Destinations always use the registry; this moves legacy identity labels onto registry keys.
    'launch_enabled' => (bool) env('AUTH_MANAGER_APP_REGISTRY_LAUNCH_ENABLED', false),
    // Optional registry key for non-administrators visiting the provider home.
    'default_application' => env('AUTH_MANAGER_DEFAULT_APPLICATION'),
];
