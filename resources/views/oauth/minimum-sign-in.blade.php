@extends('layouts.app')
@section('title', 'Stronger sign-in needed')
@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush
@section('content')
<main class="mx-auto max-w-lg px-4 py-12">
    <div class="space-y-5 rounded-xl border border-border bg-card p-6 text-card-foreground">
        <h1 class="text-xl font-semibold"><bdi>{{ $application }}</bdi> needs a stronger sign-in</h1>
        <p>Signed in as <bdi>{{ auth()->user()->email }}</bdi></p>
        @php($twoSteps = $level === 'mfa' && config('auth-manager.sign_in.code_after_password'))
        <p>
            @if ($twoSteps)
                It accepts a password followed by an emailed code, or a passkey.
            @else
                It only accepts a sign-in with a passkey, confirmed with your fingerprint, face or device PIN.
            @endif
        </p>
        @if ($obstacle === 'organization')
            <p>Your account signs in through your organization, which doesn’t count here. Contact your administrator.</p>
        @elseif ($obstacle === 'test_login')
            <p>A test login can’t sign in this way.</p>
        @elseif ($obstacle === 'no_passkey')
            <p>Your account has no passkey yet. Add one, then open <bdi>{{ $application }}</bdi> again and sign in with it.</p>
            <x-ui.button :href="route('auth-manager.settings.passkeys')">Add a passkey</x-ui.button>
        @else
            <x-ui.button :href="$retry">Sign in again</x-ui.button>
        @endif
        @if ($back !== null)
            <p><a href="{{ $back }}" class="text-sm underline">Return to <bdi>{{ $application }}</bdi></a></p>
        @endif
    </div>
</main>
@endsection
