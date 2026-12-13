@extends('layouts.app')
@section('title', 'Sign up for '.$application->name)
@section('content')
<main class="mx-auto max-w-xl space-y-5 px-6 py-10">
    <h1 class="text-2xl font-semibold">Sign up for {{ $application->name }}</h1>
    @if(session('sign_up_error'))<p role="alert" class="rounded border p-3" data-test="sign-up-error">{{ session('sign_up_error') }}</p>@endif
    @if($errors->any())
        <ul role="alert" class="list-disc rounded border p-3 pl-8">
            @foreach($errors->all() as $error)<li>{{ $error }}</li>@endforeach
        </ul>
    @endif
    @if($signedIn && $joined)
        <p role="status" data-test="sign-up-joined">You can sign in to {{ $application->name }} with this account.</p>
        @if($launchUrl)<a class="inline-block rounded border px-4 py-2" href="{{ $launchUrl }}">Open {{ $application->name }}</a>@endif
    @elseif($signedIn)
        <form method="post" action="{{ route('auth-manager.sign-up.store', $application->key) }}" class="space-y-3">
            @csrf
            <p>You're signed in as {{ $signedIn->email }}. Sign up for {{ $application->name }} with this account?</p>
            <button class="rounded border px-4 py-2">Sign up with this account</button>
        </form>
    @elseif($sent = session('sign_up_sent'))
        <p role="status" class="rounded border p-3" data-test="sign-up-sent">
            We emailed a link to <strong>{{ $sent }}</strong>. Open it to continue: it proves the address is yours. If you already have an account, the link signs you up with it.
        </p>
    @else
        <form method="post" action="{{ route('auth-manager.sign-up.store', $application->key) }}" class="space-y-4">
            @csrf
            <p>@if($showsServiceName){{ $application->name }} uses {{ config('app.name') }} for sign-in. @endif Enter your email address and we'll send you a link to finish signing up.</p>
            <div class="space-y-2">
                <x-ui.label for="sign-up-email">Email</x-ui.label>
                <x-ui.input id="sign-up-email" type="email" name="email" required maxlength="255" autocomplete="email" :value="old('email')" />
            </div>
            <x-ui.button type="submit" size="lg" class="w-full">Email me a link</x-ui.button>
            <p class="text-sm">Already have an account? <a class="underline" href="{{ route('auth-manager.sign-up.sign-in', $application->key) }}">Sign in</a> to sign up with it.</p>
        </form>
    @endif
</main>
@endsection
