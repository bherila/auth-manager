@extends('layouts.app')

@section('title', __('Add a passkey'))

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

{{-- Shown once a forgotten password was replaced, to someone without a passkey
     (docs/account-security.md, "After a forgotten password"). Adding one needs a script, so
     without it the page only confirms the reset and leads on. --}}
@section('content')
    <main class="mx-auto flex flex-1 w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        @unless (app(\BWH\AuthManager\Support\DeploymentBranding::class)->enabled())
            <p class="text-muted-foreground mb-3 text-center text-sm font-medium">{{ config('app.name') }}</p>
        @endunless

        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8">
            <div id="passkey-offer-mount" data-continue-url="{{ $continueUrl }}" @if ($application !== null) data-application="{{ $application }}" @endif>
                <div class="bg-muted h-80 w-full rounded-md motion-safe:animate-pulse" aria-hidden="true"></div>
            </div>
            <noscript>
                <style @cspNonce>#passkey-offer-mount { display: none; }</style>
                <h1 class="text-2xl font-semibold tracking-tight">{{ __("Password reset. You're signed in.") }}</h1>
                <x-ui.button :href="$continueUrl" size="lg" class="mt-6 w-full">{{ $application !== null ? __('Continue to :application', ['application' => $application]) : __('Continue') }}</x-ui.button>
            </noscript>
        </div>
    </main>
@endsection

@push('scripts')
    @vite(['resources/js/passkey-offer.tsx'])
@endpush
