@extends('layouts.shell')

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('title', __('People and groups'))

@section('page')
    <div class="mx-auto max-w-7xl px-4"><x-mail-delivery-alert class="mt-6" /></div>
    <div id="directory-admin-mount" data-password-min-length="{{ config('auth-manager.password_min_length') }}">
        <main class="mx-auto max-w-6xl px-4 py-10">
            <p class="sr-only">
                {{ __('A selected grant permits OAuth, but never creates a record inside a connected application.') }}
            </p>
            <div class="bg-card border-border h-48 animate-pulse rounded-xl border" aria-hidden="true"></div>
        </main>
    </div>
@endsection

@push('scripts')
    @vite(['resources/js/admin-directory.tsx'])
@endpush
