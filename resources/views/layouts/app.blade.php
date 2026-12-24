<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}" data-accent="{{ app(\BWH\AuthManager\Support\DeploymentBranding::class)->accent()->value }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <meta name="auth-manager-base" content="{{ \BWH\AuthManager\Support\Mount::path('/') }}">
    @php
        $branding = app(\BWH\AuthManager\Support\DeploymentBranding::class);
        // yieldContent() already HTML-escapes both the section and the default, so this
        // is safe to output raw; escaping again would render "&amp;amp;" for an ampersand.
        $pageTitle = trim($__env->yieldContent('title', config('app.name')));
    @endphp
    <title>{!! $pageTitle !!}{{ $branding->enabled() && $pageTitle !== e(config('app.name')) ? ' — '.config('app.name') : '' }}</title>
    @include('layouts.theme-init')
    @stack('head')
    @vite(['resources/css/app.css', 'resources/js/app.js'])
    @if ($favicon = $branding->asset('favicon'))
        <link rel="icon" href="{{ $favicon }}" />
    @endif
    @if ($colors = $branding->colorStyles())
        {{-- Validated custom property declarations only; see DeploymentBranding::colorStyles(). --}}
        <style @cspNonce>{!! $colors !!}</style>
    @endif
    @if ($stylesheet = $branding->asset('stylesheet'))
        <link rel="stylesheet" href="{{ $stylesheet }}" />
    @endif
</head>
<body class="bg-background text-foreground min-h-screen antialiased {{ $branding->enabled() ? 'provider-branded' : '' }}">
    @if ($branding->enabled() && ! $__env->hasSection('navigation-brand'))
        <header class="provider-brand flex min-h-24 items-center justify-center gap-3 px-4 py-5">
            <x-deployment-brand />
        </header>
    @endif
    @yield('content')
    @stack('scripts')
</body>
</html>
