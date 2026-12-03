@extends('layouts.app')
@section('title', 'Invitation')
@section('content')
<main class="mx-auto max-w-xl space-y-5 px-6 py-10">
    <h1 class="text-2xl font-semibold">{{ $registration ? 'Sign up for '.$applicationName : "You're invited to ".$applicationName }}</h1>
    <p>This {{ $registration ? 'sign-up link' : 'invitation' }} is for <strong>{{ $invitation->email }}</strong>. It expires on {{ $invitation->expires_at->toDateString() }}.</p>
    @if(session('invitation_error'))<p role="alert" class="rounded border p-3">{{ session('invitation_error') }}</p>@endif
    @if($errors->any())
        <ul role="alert" class="list-disc rounded border p-3 pl-8">
            @foreach($errors->all() as $error)<li>{{ $error }}</li>@endforeach
        </ul>
    @endif
    @switch($state)
        @case('accept')
            <form method="post" action="{{ route('auth-manager.invitations.accept', $token) }}" class="space-y-3">
                @csrf
                <p>You're signed in as {{ $invitation->email }}. {{ $registration ? 'Continuing' : 'Accepting' }} lets this account sign in to {{ $applicationName }}.</p>
                <button class="rounded border px-4 py-2">{{ $registration ? 'Continue' : 'Accept invitation' }}</button>
            </form>
            @break
        @case('sign_in')
            <p>An account with this address already exists. Sign in to it to {{ $registration ? 'continue' : 'accept' }}.</p>
            <a class="inline-block rounded border px-4 py-2" href="{{ route('auth-manager.invitations.sign-in', $token) }}">Sign in as {{ $invitation->email }}</a>
            @break
        @case('wrong_account')
            <p role="alert">You're signed in as a different account. Only the account for {{ $invitation->email }} can use this {{ $registration ? 'link' : 'invitation' }}.</p>
            <form method="post" action="{{ route('auth-manager.invitations.sign-out', $token) }}">
                @csrf
                <button class="rounded border px-4 py-2">Sign out and continue</button>
            </form>
            @break
        @case('ambiguous')
            <p role="alert">This invitation can't be accepted here: more than one account matches its address. Contact the person who invited you.</p>
            @break
        @case('disabled')
            <p role="alert">The account for this address can't sign in, so it can't accept this invitation. Contact the person who invited you.</p>
            @break
        @default
            @if($needsCode && ! $codeLive)
                <form method="post" action="{{ route('auth-manager.invitations.code', $token) }}" class="space-y-3">
                    @csrf
                    <p>Create your account to accept. First, confirm this email address is yours: we'll email a 6-digit code to <strong>{{ $invitation->email }}</strong>.</p>
                    <button class="rounded border px-4 py-2">Email me a code</button>
                </form>
                @break
            @endif
            @if($needsCode && session('invitation_code_sent'))
                <p role="status" class="rounded border p-3">We emailed a code to {{ $invitation->email }}. It expires in {{ $codeMinutes }} minutes.</p>
            @endif
            <form method="post" action="{{ route('auth-manager.invitations.accept', $token) }}" class="space-y-4">
                @csrf
                <p>Create your account to {{ $registration ? 'continue' : 'accept' }}. You'll sign in with this email address.</p>
                @if($needsCode)
                    <label class="block">Code from the email <input type="text" name="code" required inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" class="rounded border bg-background p-2"></label>
                @endif
                <label class="block">Email <input type="email" value="{{ $invitation->email }}" readonly class="rounded border bg-background p-2"></label>
                <label class="block">Name <input type="text" name="name" required maxlength="255" autocomplete="name" value="{{ old('name') }}" class="rounded border bg-background p-2"></label>
                <label class="block">Password <input type="password" name="password" required minlength="{{ config('auth-manager.password_min_length') }}" autocomplete="new-password" class="rounded border bg-background p-2"></label>
                <label class="block">Confirm password <input type="password" name="password_confirmation" required minlength="{{ config('auth-manager.password_min_length') }}" autocomplete="new-password" class="rounded border bg-background p-2"></label>
                <p class="text-sm">At least {{ config('auth-manager.password_min_length') }} characters.</p>
                <button class="rounded border px-4 py-2">{{ $registration ? 'Create account' : 'Create account and accept' }}</button>
            </form>
            @if($needsCode)
                <form method="post" action="{{ route('auth-manager.invitations.code', $token) }}">
                    @csrf
                    <button class="rounded border px-4 py-2">Send a new code</button>
                </form>
            @endif
    @endswitch
</main>
@endsection
