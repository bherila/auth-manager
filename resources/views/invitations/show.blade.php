@extends('layouts.app')
@use('BWH\AuthManager\Support\Duration')
@use('BWH\AuthManager\Support\RichText')
@section('title', __('Invitation'))
@section('content')
    <main class="mx-auto flex flex-1 w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8">
            <h1 class="text-2xl font-semibold tracking-tight">{{ $registration ? __('Sign up for :application', ['application' => $applicationName]) : __("You're invited to :application", ['application' => $applicationName]) }}</h1>
            <p class="text-muted-foreground mt-2 text-sm">{{ $registration
                ? RichText::of('This sign-up link is for :email. It expires on :date.', ['email' => RichText::strong($invitation->email, 'text-foreground'), 'date' => $invitation->expires_at->isoFormat('ll')])
                : RichText::of('This invitation is for :email. It expires on :date.', ['email' => RichText::strong($invitation->email, 'text-foreground'), 'date' => $invitation->expires_at->isoFormat('ll')]) }}</p>

            <div class="mt-6 space-y-4">
                @if(session('invitation_error'))
                    <p role="alert" class="border-destructive/40 bg-destructive/10 text-destructive rounded-md border px-3 py-2 text-sm">{{ session('invitation_error') }}</p>
                @endif
                @if($errors->any())
                    <ul role="alert" class="border-destructive/40 bg-destructive/10 text-destructive list-disc rounded-md border py-2 pe-3 ps-8 text-sm">
                        @foreach($errors->all() as $error)<li>{{ $error }}</li>@endforeach
                    </ul>
                @endif

                @switch($state)
                    @case('accept')
                        <form method="post" action="{{ route('auth-manager.invitations.accept', $token) }}" class="space-y-4">
                            @csrf
                            <p class="text-sm">{{ $registration
                                ? __("You're signed in as :email. Continuing lets this account sign in to :application.", ['email' => $invitation->email, 'application' => $applicationName])
                                : __("You're signed in as :email. Accepting lets this account sign in to :application.", ['email' => $invitation->email, 'application' => $applicationName]) }}</p>
                            <x-ui.button type="submit" size="lg" class="w-full">{{ $registration ? __('Continue') : __('Accept invitation') }}</x-ui.button>
                        </form>
                        @break
                    @case('sign_in')
                        <p class="text-sm">{{ $registration ? __('An account with this address already exists. Sign in to it to continue.') : __('An account with this address already exists. Sign in to it to accept.') }}</p>
                        <x-ui.button :href="route('auth-manager.invitations.sign-in', $token)" size="lg" class="w-full">{{ __('Sign in as :email', ['email' => $invitation->email]) }}</x-ui.button>
                        @break
                    @case('wrong_account')
                        <p role="alert" class="text-sm">{{ $registration
                            ? __("You're signed in as a different account. Only the account for :email can use this link.", ['email' => $invitation->email])
                            : __("You're signed in as a different account. Only the account for :email can use this invitation.", ['email' => $invitation->email]) }}</p>
                        <form method="post" action="{{ route('auth-manager.invitations.sign-out', $token) }}">
                            @csrf
                            <x-ui.button type="submit" size="lg" class="w-full">{{ __('Sign out and continue') }}</x-ui.button>
                        </form>
                        @break
                    @case('ambiguous')
                        <p role="alert" class="text-sm">{{ __("This invitation can't be accepted here: more than one account matches its address. Contact the person who invited you.") }}</p>
                        @break
                    @case('disabled')
                        <p role="alert" class="text-sm">{{ __("The account for this address can't sign in, so it can't accept this invitation. Contact the person who invited you.") }}</p>
                        @break
                    @case('organization')
                        <p role="alert" class="text-sm" data-test="invitation-organization">{{ __("People at your organization sign in here through their organization account, so you can't create a password. An administrator has to set up your account first. Contact the person who invited you, then open this link again.") }}</p>
                        @break
                    @default
                        @if($needsCode && ! $codeLive)
                            <form method="post" action="{{ route('auth-manager.invitations.code', $token) }}" class="space-y-4">
                                @csrf
                                <p class="text-sm">{{ RichText::of("Create your account to accept. First, confirm this email address is yours: we'll email a 6-digit code to :email.", ['email' => RichText::strong($invitation->email)]) }}</p>
                                <x-ui.button type="submit" size="lg" class="w-full">{{ __('Email me a code') }}</x-ui.button>
                            </form>
                            @break
                        @endif
                        @if($needsCode && session('invitation_code_sent'))
                            <p role="status" class="border-border bg-muted rounded-md border px-3 py-2 text-sm">{{ __('We emailed a code to :email. It expires in :duration.', ['email' => $invitation->email, 'duration' => Duration::minutes($codeMinutes)]) }}</p>
                        @endif
                        {{-- Each label sits above its field, full width, as on the sign-in and
                             password reset pages. Inline labels left every field at its own
                             ragged indent (reported on the sign-up link, 2026-12-11). --}}
                        <form method="post" action="{{ route('auth-manager.invitations.accept', $token) }}" class="space-y-4" data-test="invitation-create-account">
                            @csrf
                            <p class="text-sm">{{ $registration ? __("Create your account to continue. You'll sign in with this email address.") : __("Create your account to accept. You'll sign in with this email address.") }}</p>
                            @if($needsCode)
                                <div class="space-y-2">
                                    <x-ui.label for="invitation-code">{{ __('Code from the email') }}</x-ui.label>
                                    <x-ui.input id="invitation-code" type="text" name="code" required inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" />
                                </div>
                            @endif
                            <div class="space-y-2">
                                <x-ui.label for="invitation-email">{{ __('Email') }}</x-ui.label>
                                <x-ui.input id="invitation-email" type="email" :value="$invitation->email" readonly class="text-muted-foreground" />
                            </div>
                            <div class="space-y-2">
                                <x-ui.label for="invitation-name">{{ __('Name') }}</x-ui.label>
                                <x-ui.input id="invitation-name" type="text" name="name" required maxlength="255" autocomplete="name" :value="old('name')" />
                            </div>
                            <div class="space-y-2">
                                <x-ui.label for="invitation-password">{{ __('Password') }}</x-ui.label>
                                <x-ui.input id="invitation-password" type="password" name="password" required minlength="{{ config('auth-manager.password_min_length') }}" autocomplete="new-password" aria-describedby="invitation-password-hint" />
                                <p id="invitation-password-hint" class="text-muted-foreground text-sm">{{ trans_choice('At least :count character.|At least :count characters.', config('auth-manager.password_min_length')) }}</p>
                            </div>
                            <div class="space-y-2">
                                <x-ui.label for="invitation-password-confirmation">{{ __('Confirm password') }}</x-ui.label>
                                <x-ui.input id="invitation-password-confirmation" type="password" name="password_confirmation" required minlength="{{ config('auth-manager.password_min_length') }}" autocomplete="new-password" />
                            </div>
                            <x-ui.button type="submit" size="lg" class="w-full">{{ $registration ? __('Create account') : __('Create account and accept') }}</x-ui.button>
                        </form>
                        @if($needsCode)
                            <form method="post" action="{{ route('auth-manager.invitations.code', $token) }}" class="flex justify-center">
                                @csrf
                                <x-ui.button type="submit" variant="link">{{ __('Send a new code') }}</x-ui.button>
                            </form>
                        @endif
                @endswitch
            </div>
        </div>
    </main>
@endsection
