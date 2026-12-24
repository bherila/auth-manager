@extends('layouts.app')

@section('title', __('Set a new password'))

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('content')
    <main class="mx-auto flex flex-1 w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8">
            <h1 class="text-2xl font-semibold tracking-tight">{{ __('Set a new password') }}</h1>

            <div class="mt-6">
                @if ($errors->any())
                    <div role="alert" class="border-destructive/40 bg-destructive/10 text-destructive mb-4 rounded-md border px-3 py-2 text-sm">
                        {{ $errors->first() }}
                    </div>
                @endif

                <form method="POST" action="{{ route('auth-manager.password.update') }}" class="space-y-4">
                    @csrf
                    @if ($clientId !== null)
                        <input type="hidden" name="client_id" value="{{ $clientId }}" />
                    @endif
                    <input type="hidden" name="token" value="{{ $token }}" />
                    <div class="space-y-2">
                        <x-ui.label for="email">{{ __('Email') }}</x-ui.label>
                        <x-ui.input
                            type="email"
                            id="email"
                            name="email"
                            :value="old('email', $email)"
                            required
                            autocomplete="username"
                            autocapitalize="none"
                            spellcheck="false"
                        />
                    </div>
                    <div class="space-y-2">
                        <x-ui.label for="password">{{ __('New password') }}</x-ui.label>
                        <x-ui.input
                            type="password"
                            id="password"
                            name="password"
                            required
                            minlength="{{ config('auth-manager.password_min_length') }}"
                            maxlength="72"
                            autocomplete="new-password"
                        />
                        <p class="text-muted-foreground text-sm">{{ trans_choice('Use at least :count character.|Use at least :count characters.', config('auth-manager.password_min_length')) }}</p>
                    </div>
                    <div class="space-y-2">
                        <x-ui.label for="password_confirmation">{{ __('Confirm new password') }}</x-ui.label>
                        <x-ui.input
                            type="password"
                            id="password_confirmation"
                            name="password_confirmation"
                            required
                            minlength="{{ config('auth-manager.password_min_length') }}"
                            maxlength="72"
                            autocomplete="new-password"
                        />
                    </div>
                    <x-ui.button type="submit" size="lg" class="w-full">{{ __('Reset password') }}</x-ui.button>
                </form>
            </div>

            <a href="{{ $clientId === null ? route('auth-manager.login') : route('auth-manager.sign-in-return', ['client_id' => $clientId]) }}" class="mt-4 inline-block text-sm underline">{{ __('Back to sign in') }}</a>
        </div>
    </main>
@endsection
