@extends('layouts.app')
@section('title', 'Sign up for '.$application->name)
@section('content')
    <main class="mx-auto flex min-h-screen w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8" data-test="sign-up-card">
            <h1 class="text-2xl font-semibold tracking-tight">Sign up for {{ $application->name }}</h1>

            <div class="mt-6 space-y-4">
                @if(session('sign_up_error'))
                    <p role="alert" class="border-destructive/40 bg-destructive/10 text-destructive rounded-md border px-3 py-2 text-sm" data-test="sign-up-error">{{ session('sign_up_error') }}</p>
                @endif
                @if($errors->any())
                    <ul role="alert" class="border-destructive/40 bg-destructive/10 text-destructive list-disc rounded-md border py-2 pr-3 pl-8 text-sm">
                        @foreach($errors->all() as $error)<li>{{ $error }}</li>@endforeach
                    </ul>
                @endif
                @if($signedIn && $joined)
                    <p role="status" class="text-sm" data-test="sign-up-joined">You can sign in to {{ $application->name }} with this account.</p>
                    @if($launchUrl)<x-ui.button :href="$launchUrl" size="lg" class="w-full">Open {{ $application->name }}</x-ui.button>@endif
                @elseif($signedIn)
                    <form method="post" action="{{ route('auth-manager.sign-up.store', $application->key) }}" class="space-y-4">
                        @csrf
                        <p class="text-sm">You're signed in as {{ $signedIn->email }}. Sign up for {{ $application->name }} with this account?</p>
                        <x-ui.button type="submit" size="lg" class="w-full">Sign up with this account</x-ui.button>
                    </form>
                @elseif($sent = session('sign_up_sent'))
                    <p role="status" class="border-border bg-muted rounded-md border px-3 py-2 text-sm" data-test="sign-up-sent">
                        We emailed a link to <strong>{{ $sent }}</strong>. Open it to continue: it proves the address is yours. If you already have an account, the link signs you up with it.
                    </p>
                @else
                    <form method="post" action="{{ route('auth-manager.sign-up.store', $application->key) }}" class="space-y-4">
                        @csrf
                        <p class="text-sm">@if($showsServiceName){{ $application->name }} uses {{ config('app.name') }} for sign-in. @endif Enter your email address and we'll send you a link to finish signing up.</p>
                        <div class="space-y-2">
                            <x-ui.label for="sign-up-email">Email</x-ui.label>
                            <x-ui.input id="sign-up-email" type="email" name="email" required maxlength="255" autocomplete="email" :value="old('email')" />
                        </div>
                        <x-ui.button type="submit" size="lg" class="w-full">Email me a link</x-ui.button>
                        <p class="text-muted-foreground text-sm">Already have an account? <a class="text-foreground underline" href="{{ route('auth-manager.sign-up.sign-in', $application->key) }}">Sign in</a> to sign up with it.</p>
                    </form>
                @endif
            </div>
        </div>
    </main>
@endsection
