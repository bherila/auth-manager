@extends('layouts.app')
@section('title', 'Invitation')
@section('content')
    <main class="mx-auto flex min-h-screen w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8">
            <h1 class="text-2xl font-semibold tracking-tight">{{ $registration ? 'Sign up for '.$applicationName : "You're invited to ".$applicationName }}</h1>
            <p class="text-muted-foreground mt-2 text-sm">This {{ $registration ? 'sign-up link' : 'invitation' }} is for <strong class="text-foreground">{{ $invitation->email }}</strong>. It expires on {{ $invitation->expires_at->toDateString() }}.</p>

            <div class="mt-6 space-y-4">
                @if(session('invitation_error'))
                    <p role="alert" class="border-destructive/40 bg-destructive/10 text-destructive rounded-md border px-3 py-2 text-sm">{{ session('invitation_error') }}</p>
                @endif
                @if($errors->any())
                    <ul role="alert" class="border-destructive/40 bg-destructive/10 text-destructive list-disc rounded-md border py-2 pr-3 pl-8 text-sm">
                        @foreach($errors->all() as $error)<li>{{ $error }}</li>@endforeach
                    </ul>
                @endif

                @switch($state)
                    @case('accept')
                        <form method="post" action="{{ route('auth-manager.invitations.accept', $token) }}" class="space-y-4">
                            @csrf
                            <p class="text-sm">You're signed in as {{ $invitation->email }}. {{ $registration ? 'Continuing' : 'Accepting' }} lets this account sign in to {{ $applicationName }}.</p>
                            <x-ui.button type="submit" size="lg" class="w-full">{{ $registration ? 'Continue' : 'Accept invitation' }}</x-ui.button>
                        </form>
                        @break
                    @case('sign_in')
                        <p class="text-sm">An account with this address already exists. Sign in to it to {{ $registration ? 'continue' : 'accept' }}.</p>
                        <x-ui.button :href="route('auth-manager.invitations.sign-in', $token)" size="lg" class="w-full">Sign in as {{ $invitation->email }}</x-ui.button>
                        @break
                    @case('wrong_account')
                        <p role="alert" class="text-sm">You're signed in as a different account. Only the account for {{ $invitation->email }} can use this {{ $registration ? 'link' : 'invitation' }}.</p>
                        <form method="post" action="{{ route('auth-manager.invitations.sign-out', $token) }}">
                            @csrf
                            <x-ui.button type="submit" size="lg" class="w-full">Sign out and continue</x-ui.button>
                        </form>
                        @break
                    @case('ambiguous')
                        <p role="alert" class="text-sm">This invitation can't be accepted here: more than one account matches its address. Contact the person who invited you.</p>
                        @break
                    @case('disabled')
                        <p role="alert" class="text-sm">The account for this address can't sign in, so it can't accept this invitation. Contact the person who invited you.</p>
                        @break
                    @case('organization')
                        <p role="alert" class="text-sm" data-test="invitation-organization">People at your organization sign in here through their organization account, so you can't create a password. An administrator has to set up your account first. Contact the person who invited you, then open this link again.</p>
                        @break
                    @default
                        @if($needsCode && ! $codeLive)
                            <form method="post" action="{{ route('auth-manager.invitations.code', $token) }}" class="space-y-4">
                                @csrf
                                <p class="text-sm">Create your account to accept. First, confirm this email address is yours: we'll email a 6-digit code to <strong>{{ $invitation->email }}</strong>.</p>
                                <x-ui.button type="submit" size="lg" class="w-full">Email me a code</x-ui.button>
                            </form>
                            @break
                        @endif
                        @if($needsCode && session('invitation_code_sent'))
                            <p role="status" class="border-border bg-muted rounded-md border px-3 py-2 text-sm">We emailed a code to {{ $invitation->email }}. It expires in {{ $codeMinutes }} minutes.</p>
                        @endif
                        {{-- Each label sits above its field, full width, as on the sign-in and
                             password reset pages. Inline labels left every field at its own
                             ragged indent (reported on the sign-up link, 2026-12-11). --}}
                        <form method="post" action="{{ route('auth-manager.invitations.accept', $token) }}" class="space-y-4" data-test="invitation-create-account">
                            @csrf
                            <p class="text-sm">Create your account to {{ $registration ? 'continue' : 'accept' }}. You'll sign in with this email address.</p>
                            @if($needsCode)
                                <div class="space-y-2">
                                    <x-ui.label for="invitation-code">Code from the email</x-ui.label>
                                    <x-ui.input id="invitation-code" type="text" name="code" required inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" />
                                </div>
                            @endif
                            <div class="space-y-2">
                                <x-ui.label for="invitation-email">Email</x-ui.label>
                                <x-ui.input id="invitation-email" type="email" :value="$invitation->email" readonly class="text-muted-foreground" />
                            </div>
                            <div class="space-y-2">
                                <x-ui.label for="invitation-name">Name</x-ui.label>
                                <x-ui.input id="invitation-name" type="text" name="name" required maxlength="255" autocomplete="name" :value="old('name')" />
                            </div>
                            <div class="space-y-2">
                                <x-ui.label for="invitation-password">Password</x-ui.label>
                                <x-ui.input id="invitation-password" type="password" name="password" required minlength="{{ config('auth-manager.password_min_length') }}" autocomplete="new-password" aria-describedby="invitation-password-hint" />
                                <p id="invitation-password-hint" class="text-muted-foreground text-sm">At least {{ config('auth-manager.password_min_length') }} characters.</p>
                            </div>
                            <div class="space-y-2">
                                <x-ui.label for="invitation-password-confirmation">Confirm password</x-ui.label>
                                <x-ui.input id="invitation-password-confirmation" type="password" name="password_confirmation" required minlength="{{ config('auth-manager.password_min_length') }}" autocomplete="new-password" />
                            </div>
                            <x-ui.button type="submit" size="lg" class="w-full">{{ $registration ? 'Create account' : 'Create account and accept' }}</x-ui.button>
                        </form>
                        @if($needsCode)
                            <form method="post" action="{{ route('auth-manager.invitations.code', $token) }}" class="flex justify-center">
                                @csrf
                                <x-ui.button type="submit" variant="link">Send a new code</x-ui.button>
                            </form>
                        @endif
                @endswitch
            </div>
        </div>
    </main>
@endsection
