@props(['compact' => false])
@php
    $branding = app(\BWH\AuthManager\Support\DeploymentBranding::class);
    $lightLogo = $branding->asset('logo_light');
    $darkLogo = $branding->asset('logo_dark') ?? $lightLogo;
    $nameInLogo = $branding->logoIncludesName();
    $logoAlt = $nameInLogo ? config('app.name') : '';
    $size = ! $compact ? 'max-h-12 max-w-48' : ($nameInLogo ? 'min-w-0 max-h-8 max-w-36' : 'size-7 shrink-0');
@endphp
@if ($lightLogo)
    <img src="{{ $lightLogo }}" alt="{{ $logoAlt }}" class="{{ $size }} object-contain dark:hidden" />
    <img src="{{ $darkLogo }}" alt="{{ $logoAlt }}" class="hidden {{ $size }} object-contain dark:block" />
@elseif ($compact)
    <span class="bg-primary text-primary-foreground flex size-7 shrink-0 items-center justify-center rounded-lg text-xs font-bold" aria-hidden="true">{{ mb_strtoupper(mb_substr(config('app.name'), 0, 1)) }}</span>
@endif
@unless ($nameInLogo)
    <span class="{{ $compact ? 'truncate' : 'font-semibold' }}">{{ config('app.name') }}</span>
@endunless
