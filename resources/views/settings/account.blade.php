@extends('layouts.app')

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('title', 'Account and security')

@section('content')
    <main class="mx-auto max-w-2xl space-y-8 px-4 py-10">
        <a href="{{ route('auth-manager.home') }}" class="text-muted-foreground text-sm underline">Back to home</a>
        <header>
            <h1 class="text-2xl font-semibold tracking-tight">Account and security</h1>
            <p class="text-muted-foreground mt-2">Manage how you sign in to this identity provider.</p>
        </header>
        <section aria-labelledby="profile-heading" class="rounded-xl border border-border bg-card p-6">
            <h2 id="profile-heading" class="text-lg font-semibold">Your profile</h2>
            <dl class="mt-4 space-y-2"><dt class="text-muted-foreground text-sm">Name</dt><dd>{{ $person->name }}</dd><dt class="text-muted-foreground text-sm">Email</dt><dd>{{ $person->email }}</dd></dl>
            <p class="text-muted-foreground mt-4 text-sm">Contact an administrator to change your name or email. Application preferences and report settings stay in each application.</p>
        </section>
        <section aria-labelledby="password-heading" class="rounded-xl border border-border bg-card p-6">
            <h2 id="password-heading" class="text-lg font-semibold">Change password</h2>
            <p class="text-muted-foreground mt-2 text-sm">Confirm your current password. Changing it signs you out of provider sessions and revokes connected application tokens. Applications may keep their own session until they next check with this provider.</p>
            <div id="account-settings-mount" data-password-min-length="{{ config('auth-manager.password_min_length') }}" data-password-url="{{ route('auth-manager.settings.password') }}" data-login-url="{{ route('auth-manager.login') }}"></div>
            <noscript><p class="mt-4">Enable JavaScript to change your password.</p></noscript>
        </section>
        <section aria-labelledby="passkeys-heading" class="rounded-xl border border-border bg-card p-6">
            <h2 id="passkeys-heading" class="text-lg font-semibold">Passkeys</h2>
            <p class="text-muted-foreground my-3 text-sm">Passkeys belong to the domain where you register them. They are never copied between providers. Keep access to your email or password before removing a passkey. A passkey sign-in may require signing in again on your next visit.</p>
            <x-ui.button :href="route('auth-manager.settings.passkeys')" variant="outline">Manage passkeys</x-ui.button>
        </section>
        @if ($linkedIdentities !== null)
            <section aria-labelledby="linked-identities-heading" class="rounded-xl border border-border bg-card p-6" data-test="linked-identities">
                <h2 id="linked-identities-heading" class="text-lg font-semibold">Linked sign-in</h2>
                <p class="text-muted-foreground mt-2 text-sm">Other identity providers you can sign in through. They never change your account, your applications or your access here. To link one, choose it on the sign-in page while signed out; you then sign in here to confirm. Contact an administrator to unlink one.</p>
                @if (session('status'))
                    <p role="status" class="mt-3 text-sm">{{ session('status') }}</p>
                @endif
                @error('link')
                    <p role="alert" class="border-destructive/40 bg-destructive/10 text-destructive mt-3 rounded-md border px-3 py-2 text-sm">{{ $message }}</p>
                @enderror
                @if ($linkedIdentities === [])
                    <p class="mt-4 text-sm">No other identity provider is linked to your account.</p>
                @else
                    <ul class="mt-4 space-y-2">
                        @foreach ($linkedIdentities as $linked)
                            <li class="text-sm"><span class="font-medium">{{ $linked['provider']['display_name'] ?? 'Removed provider' }}</span> <span class="text-muted-foreground">linked {{ $linked['linked_at'] }}</span></li>
                        @endforeach
                    </ul>
                @endif
            </section>
        @endif
        @if ($trustedDevices !== null)
            <section aria-labelledby="trusted-devices-heading" class="rounded-xl border border-border bg-card p-6">
                <h2 id="trusted-devices-heading" class="text-lg font-semibold">Trusted browsers</h2>
                <p class="text-muted-foreground mt-2 text-sm">These browsers can sign in with your password and skip the emailed code. An application that asks for a second factor still gets the code, and so does managing passkeys. Changing or resetting your password removes them all. Removing one doesn't sign that browser out.</p>
                @if (session('trusted-devices-status'))
                    <p role="status" class="mt-3 text-sm">{{ session('trusted-devices-status') }}</p>
                @endif
                @if ($trustedDevices->isEmpty())
                    <p class="text-muted-foreground mt-4 text-sm">No trusted browsers.</p>
                @else
                    <ul class="mt-4 space-y-3">
                        @foreach ($trustedDevices as $entry)
                            <li class="flex items-center justify-between gap-4 rounded-md border border-border p-3">
                                <div class="min-w-0 text-sm">
                                    <p class="font-medium">{{ $entry['device']->label() }}@if ($entry['current']) <span class="text-muted-foreground font-normal">(this browser)</span>@endif</p>
                                    <p class="text-muted-foreground">Added {{ $entry['device']->created_at->toFormattedDateString() }}. Last used {{ $entry['device']->last_used_at?->toFormattedDateString() ?? 'never' }}. Expires {{ $entry['device']->expires_at->toFormattedDateString() }}.</p>
                                </div>
                                <form method="POST" action="{{ route('auth-manager.settings.trusted-devices.destroy', ['device' => $entry['device']->getKey()]) }}">
                                    @csrf
                                    @method('DELETE')
                                    <x-ui.button type="submit" variant="outline" size="sm">Remove</x-ui.button>
                                </form>
                            </li>
                        @endforeach
                    </ul>
                    <form method="POST" action="{{ route('auth-manager.settings.trusted-devices.destroy-all') }}" class="mt-4">
                        @csrf
                        @method('DELETE')
                        <x-ui.button type="submit" variant="outline">Remove all</x-ui.button>
                    </form>
                @endif
            </section>
        @endif
        <section aria-labelledby="recovery-heading">
            <h2 id="recovery-heading" class="text-lg font-semibold">Trouble signing in?</h2>
            <p class="text-muted-foreground mt-2 text-sm">@if (config('auth-manager.sign_in.password_reset'))If you forgot your password, you can reset it from the sign-in page using your account email.@else Use an emailed sign-in code from the sign-in page if you can access your account email. If you forgot your password, an administrator must reset it.@endif If you cannot access your email, contact an administrator. Name and email changes are administrator-managed.</p>
            <a href="{{ route('auth-manager.login') }}" class="mt-3 inline-block text-sm underline">Go to sign in</a>
        </section>
    </main>
@endsection

@push('scripts')
    @vite(['resources/js/account-settings.tsx'])
@endpush
