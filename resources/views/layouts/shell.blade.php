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
        <div class="min-h-screen lg:grid lg:grid-cols-[15rem_minmax(0,1fr)] lg:grid-rows-[auto_1fr]" data-provider-shell>
            <header class="bg-background/95 border-border sticky top-0 z-40 flex h-14 items-center gap-2 border-b px-3 backdrop-blur lg:col-span-2 lg:px-4">
                <details class="relative lg:hidden" data-shell-menu>
                    <summary class="hover:bg-accent flex size-9 cursor-pointer list-none items-center justify-center rounded-md [&::-webkit-details-marker]:hidden" aria-label="Menu">
                        <x-nav-icon name="menu" class="size-5" />
                    </summary>
                    <div class="bg-popover border-border absolute top-full left-0 z-50 mt-2 w-64 rounded-xl border p-2 shadow-lg">
                        @include('layouts.shell-nav', ['sections' => $navigation['sections'], 'class' => ''])
                    </div>
                </details>
                <a href="{{ route('auth-manager.applications') }}" class="flex items-center gap-2 rounded-md px-1 font-semibold tracking-tight no-underline">
                    <span class="bg-primary text-primary-foreground flex size-7 items-center justify-center rounded-lg text-xs font-bold" aria-hidden="true">{{ mb_strtoupper(mb_substr(config('app.name'), 0, 1)) }}</span>
                    <span class="truncate">{{ config('app.name') }}</span>
                </a>
                <div class="ml-auto flex items-center gap-1">
                    <div id="provider-app-switcher" class="flex size-9 items-center justify-center"></div>
                    <a href="{{ route('auth-manager.settings.account') }}" class="hover:bg-accent hidden items-center gap-2 rounded-md px-2 py-1.5 text-sm no-underline sm:flex" title="{{ $navigation['user']['email'] }}">
                        <span class="bg-muted text-muted-foreground flex size-7 items-center justify-center rounded-full text-xs font-semibold" aria-hidden="true">{{ mb_strtoupper(mb_substr($navigation['user']['name'] !== '' ? $navigation['user']['name'] : $navigation['user']['email'], 0, 1)) }}</span>
                        <span class="max-w-40 truncate">{{ $navigation['user']['name'] !== '' ? $navigation['user']['name'] : $navigation['user']['email'] }}</span>
                    </a>
                    <form method="post" action="{{ $navigation['logout'] }}">
                        @csrf
                        <button type="submit" class="hover:bg-accent text-muted-foreground hover:text-foreground flex size-9 items-center justify-center rounded-md" aria-label="Sign out" title="Sign out">
                            <x-nav-icon name="logout" class="size-4" />
                        </button>
                    </form>
                </div>
            </header>
            <aside class="border-border hidden border-r lg:block">
                <div class="sticky top-14 max-h-[calc(100dvh-3.5rem)] overflow-y-auto p-3">
                    @include('layouts.shell-nav', ['sections' => $navigation['sections'], 'class' => ''])
                </div>
            </aside>
            <div class="min-w-0">
                @yield('page')
            </div>
        </div>
    @endif
@endsection
