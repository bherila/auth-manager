@extends('layouts.app')
@use('BWH\AuthManager\Support\RichText')
@section('title', __('Sign up for :application', ['application' => $application->name]))
@section('content')
    <main class="mx-auto flex flex-1 w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8" data-test="sign-up-card">
            <h1 class="text-2xl font-semibold tracking-tight">{{ __('Sign up for :application', ['application' => $application->name]) }}</h1>

            <div class="mt-6 space-y-4">
                @if(session('sign_up_error'))
                    <p role="alert" class="border-destructive/40 bg-destructive/10 text-destructive rounded-md border px-3 py-2 text-sm" data-test="sign-up-error">{{ session('sign_up_error') }}</p>
                @endif
                @if($errors->any())
                    <ul role="alert" class="border-destructive/40 bg-destructive/10 text-destructive list-disc rounded-md border py-2 pe-3 ps-8 text-sm">
                        @foreach($errors->all() as $error)<li>{{ $error }}</li>@endforeach
                    </ul>
                @endif
                @if($signedIn && $joined)
                    <p role="status" class="text-sm" data-test="sign-up-joined">{{ __('You can sign in to :application with this account.', ['application' => $application->name]) }}</p>
                    @if($launchUrl)<x-ui.button :href="$launchUrl" size="lg" class="w-full">{{ __('Open :application', ['application' => $application->name]) }}</x-ui.button>@endif
                @elseif($signedIn)
                    <form method="post" action="{{ route('auth-manager.sign-up.store', $application->key) }}" class="space-y-4">
                        @csrf
                        <p class="text-sm">{{ __("You're signed in as :email. Sign up for :application with this account?", ['email' => $signedIn->email, 'application' => $application->name]) }}</p>
                        <x-ui.button type="submit" size="lg" class="w-full">{{ __('Sign up with this account') }}</x-ui.button>
                    </form>
                @elseif($sent = session('sign_up_sent'))
                    <p role="status" class="border-border bg-muted rounded-md border px-3 py-2 text-sm" data-test="sign-up-sent">
                        {{ RichText::of('We emailed a link to :email. Open it to continue: it proves the address is yours. If you already have an account, the link signs you up with it.', ['email' => RichText::strong($sent)]) }}
                    </p>
                @else
                    <form method="post" action="{{ route('auth-manager.sign-up.store', $application->key) }}" class="space-y-4">
                        @csrf
                        <p class="text-sm">@if($showsServiceName){{ __(':application uses :service for sign-in.', ['application' => $application->name, 'service' => config('app.name')]) }} @endif {{ __("Enter your email address and we'll send you a link to finish signing up.") }}</p>
                        <div class="space-y-2">
                            <x-ui.label for="sign-up-email">{{ __('Email') }}</x-ui.label>
                            <x-ui.input id="sign-up-email" type="email" name="email" required maxlength="255" autocomplete="email" :value="old('email')" />
                        </div>
                        <x-ui.button type="submit" size="lg" class="w-full">{{ __('Email me a link') }}</x-ui.button>
                        <p class="text-muted-foreground text-sm">{{ RichText::of('Already have an account? :sign_in to sign up with it.', ['sign_in' => RichText::link(route('auth-manager.sign-up.sign-in', $application->key), __('Sign in'), 'text-foreground underline')]) }}</p>
                    </form>
                @endif
            </div>
        </div>
    </main>
@endsection
