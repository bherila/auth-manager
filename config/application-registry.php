<?php

return [
    // Private operator opt-in. Only mapped static clients of these applications may publish.
    'icon_publishers' => array_values(array_filter(array_map('trim', explode(',', (string) env('AUTH_MANAGER_ICON_PUBLISHERS', ''))))),
    // Destinations always use the registry; this moves legacy identity labels onto registry keys.
    'launch_enabled' => (bool) env('AUTH_MANAGER_APP_REGISTRY_LAUNCH_ENABLED', false),
    // Optional registry key for non-administrators visiting the provider home.
    'default_application' => env('AUTH_MANAGER_DEFAULT_APPLICATION'),
];
