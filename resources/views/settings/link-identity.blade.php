@extends('layouts.app')
@use('BWH\AuthManager\Support\RichText')

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('title', __('Link sign-in'))

{{-- Interactive linking (docs/federation.md, "Linking your own account"). The upstream sign-in
     completed in this browser; the person is signed in here and confirms the link explicitly. --}}
@section('content')
    <main class="mx-auto flex flex-1 w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8">
            <h1 class="text-2xl font-semibold tracking-tight">{{ __('Link :provider', ['provider' => $providerName]) }}</h1>
            <p class="text-muted-foreground mt-2 text-sm">
                {{ RichText::of("You signed in to :provider as :upstream_email. Link it to the account you're signed in to here, :email, so you can sign in with :provider next time. Your account, its applications and its access stay as they are.", [
                    'provider' => $providerName,
                    'upstream_email' => RichText::strong($upstreamEmail, 'text-foreground font-medium'),
                    'email' => auth()->user()->email,
                ]) }}
            </p>

            @error('link')
                <div role="alert" class="border-destructive/40 bg-destructive/10 text-destructive mt-4 rounded-md border px-3 py-2 text-sm">{{ $message }}</div>
            @enderror

            @if ($fresh)
                <form method="POST" action="{{ route('auth-manager.settings.linked-identities.store') }}" class="mt-6">
                    @csrf
                    <x-ui.button type="submit" size="lg" class="w-full">{{ __('Link :provider', ['provider' => $providerName]) }}</x-ui.button>
                </form>
            @elseif ($signInAgain)
                <p class="mt-4 text-sm" data-test="link-sign-in-again">{{ __("Your sign-in here can't confirm a link. Sign in again here, and you'll come straight back to link :provider.", ['provider' => $providerName]) }}</p>
                <x-ui.button :href="$signInAgain" size="lg" class="mt-4 w-full">{{ __('Sign in again') }}</x-ui.button>
            @else
                <p class="mt-4 text-sm">{{ __("Your sign-in here didn't use a passkey or an emailed code, so it can't confirm a link. Sign out, choose :provider on the sign-in page again, then sign in here with a passkey or an emailed code.", ['provider' => $providerName]) }}</p>
            @endif

            <form method="POST" action="{{ route('auth-manager.login.federation.link.cancel') }}" class="mt-3">
                @csrf
                <x-ui.button type="submit" variant="outline" class="w-full">{{ __("Don't link") }}</x-ui.button>
            </form>
        </div>
    </main>
@endsection
