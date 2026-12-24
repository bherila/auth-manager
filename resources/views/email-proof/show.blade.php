@extends('layouts.app')

@section('title', __('Confirm your email address'))

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
    <meta name="referrer" content="no-referrer" />
@endpush

@section('content')
    <main class="mx-auto flex flex-1 w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8">
            @if ($state === 'pending')
                <h1 class="text-2xl font-semibold tracking-tight">{{ __('Confirm your email address') }}</h1>
                <p class="text-muted-foreground mt-2 text-sm">{{ __('Confirm that this address is yours, so applications that need a confirmed address let you sign in.') }}</p>
                <form method="POST" action="{{ $action }}" class="mt-6">
                    @csrf
                    <x-ui.button type="submit" size="lg" class="w-full" data-test="email-proof-confirm">{{ __('Confirm my email address') }}</x-ui.button>
                </form>
            @elseif ($state === 'confirmed')
                <h1 class="text-2xl font-semibold tracking-tight">{{ __('Your email address is confirmed') }}</h1>
                <p role="status" class="text-muted-foreground mt-2 text-sm">{{ __('You can sign in to your applications now. If one already turned you away, sign in to it again.') }}</p>
            @else
                <h1 class="text-2xl font-semibold tracking-tight">{{ __("This link doesn't work") }}</h1>
                <p class="text-muted-foreground mt-2 text-sm">{{ __("It may have expired, or the account's email address has changed since it was sent. Ask your administrator to send a new one.") }}</p>
            @endif

            <a href="{{ route('auth-manager.login') }}" class="mt-4 inline-block text-sm underline">{{ __('Go to sign in') }}</a>
        </div>
    </main>
@endsection
