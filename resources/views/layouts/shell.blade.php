{{--
    Signed-in provider pages: a persistent top bar with the application switcher and the
    account, and a sidebar of the provider's own pages. A page yields `page`; a guest, or an
    account that cannot sign in, gets the page alone (docs/navigation.md).
--}}
@extends('layouts.app')

@php
    $navigation = app(\BWH\AuthManager\Support\ProviderNavigation::class)->for(request());
@endphp

@if ($navigation !== null)
    @section('navigation-brand', '1')
    @push('head')
        <script type="application/json" id="provider-shell-data">@json(['switcher' => $navigation['switcher'], 'icons' => $navigation['icons']])</script>
    @endpush
    @push('scripts')
        @vite(['resources/js/shell.tsx'])
    @endpush
@endif

@section('content')
    @if ($navigation === null)
        @yield('page')
    @else
        <x-ui::skip-link />
        <div class="flex flex-1 flex-col" data-provider-shell>
            <header class="ui-bar sticky top-0 z-40 flex h-14 items-center gap-2 px-3 lg:px-6">
                <a href="{{ route('auth-manager.applications') }}" class="flex min-w-0 items-center gap-2 rounded-md px-1 font-semibold tracking-tight no-underline lg:px-0">
                    <x-deployment-brand :compact="true" />
                </a>
                <div class="ms-auto flex shrink-0 items-center gap-1">
                    <div id="provider-app-switcher" class="flex size-9 items-center justify-center"></div>
                    <a href="{{ route('auth-manager.settings.account') }}" class="hover:bg-ui-tint hidden items-center gap-2 rounded-md px-2 py-1.5 text-sm no-underline sm:flex" title="{{ $navigation['user']['email'] }}">
                        <span class="bg-muted text-muted-foreground flex size-7 items-center justify-center rounded-full text-xs font-semibold" aria-hidden="true">{{ mb_strtoupper(mb_substr($navigation['user']['name'] !== '' ? $navigation['user']['name'] : $navigation['user']['email'], 0, 1)) }}</span>
                        <span class="max-w-40 truncate">{{ $navigation['user']['name'] !== '' ? $navigation['user']['name'] : $navigation['user']['email'] }}</span>
                    </a>
                    <form method="post" action="{{ $navigation['logout'] }}">
                        @csrf
                        <button type="submit" class="hover:bg-ui-tint flex size-9 items-center justify-center rounded-md" aria-label="{{ __('Sign out') }}" title="{{ __('Sign out') }}">
                            <x-ui::icon name="log-out" class="size-4" />
                        </button>
                    </form>
                </div>
            </header>
            <x-ui::shell class="flex-1" :label="__('Provider')" :count-label="__('needing attention')" :sections="$navigation['sections']">
                @if ($navigation['back'] !== null)
                    <x-slot:before>
                        {{-- Only a registered application's launch URL (App\Support\ReturnApplication). --}}
                        <a href="{{ $navigation['back']['url'] }}" data-nav="back" class="ui-nav-link">
                            <x-ui::icon name="arrow-left" />
                            <span class="ui-nav-label">{{ __('Back to :application', ['application' => $navigation['back']['name']]) }}</span>
                        </a>
                    </x-slot:before>
                @endif
                @yield('page')
            </x-ui::shell>
        </div>
    @endif
@endsection
