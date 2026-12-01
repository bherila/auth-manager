<?php

return [
    // Destinations always use the registry; this moves legacy identity labels onto registry keys.
    'launch_enabled' => (bool) env('AUTH_MANAGER_APP_REGISTRY_LAUNCH_ENABLED', false),
    // Optional registry key for non-administrators visiting the provider home.
    'default_application' => env('AUTH_MANAGER_DEFAULT_APPLICATION'),
];
