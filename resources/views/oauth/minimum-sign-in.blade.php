@extends('layouts.app')
@use('BWH\AuthManager\Support\RichText')
@section('title', __('Stronger sign-in needed'))
@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush
@section('content')
<main class="mx-auto max-w-lg px-4 py-12">
    <div class="space-y-5 rounded-xl border border-border bg-card p-6 text-card-foreground">
        <h1 class="text-xl font-semibold">{{ RichText::of(':application needs a stronger sign-in', ['application' => RichText::isolate($application)]) }}</h1>
        <p>{{ RichText::of('Signed in as :email', ['email' => RichText::isolate(auth()->user()->email)]) }}</p>
        @php($twoSteps = $level === 'mfa' && config('auth-manager.sign_in.code_after_password'))
        <p>
            @if ($twoSteps)
                {{ __('It accepts a password followed by an emailed code, or a passkey.') }}
            @else
                {{ __('It only accepts a sign-in with a passkey, confirmed with your fingerprint, face or device PIN.') }}
            @endif
        </p>
        @if ($obstacle === 'organization')
            <p>{{ __('Your account signs in through your organization, which doesn’t count here. Contact your administrator.') }}</p>
        @elseif ($obstacle === 'test_login')
            <p>{{ __('A test login can’t sign in this way.') }}</p>
        @elseif ($obstacle === 'no_passkey')
            <p>{{ RichText::of('Your account has no passkey yet. Add one, then open :application again and sign in with it.', ['application' => RichText::isolate($application)]) }}</p>
            <x-ui.button :href="route('auth-manager.settings.passkeys')">{{ __('Add a passkey') }}</x-ui.button>
        @else
            <x-ui.button :href="$retry">{{ __('Sign in again') }}</x-ui.button>
        @endif
        @if ($back !== null)
            <p><a href="{{ $back }}" class="text-sm underline">{{ RichText::of('Return to :application', ['application' => RichText::isolate($application)]) }}</a></p>
        @endif
    </div>
</main>
@endsection
