@extends('layouts.shell')

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('title', 'Account and security')

@section('page')
    <main class="mx-auto max-w-2xl space-y-8 px-4 py-10">
        <a href="{{ route('auth-manager.home') }}" class="text-muted-foreground text-sm underline">Back to home</a>
        <header>
            <h1 class="text-2xl font-semibold tracking-tight">Account and security</h1>
            <p class="text-muted-foreground mt-2">Manage how you sign in to this identity provider.</p>
            @if (config('auth-manager.management_agent') && !$person->isTestLogin())
                <a class="underline" href="{{ route('auth-manager.management.settings') }}">Manage an agent connection</a>
            @endif
        </header>
        <section aria-labelledby="profile-heading" class="rounded-xl border border-border bg-card p-6">
            <h2 id="profile-heading" class="text-lg font-semibold">Your profile</h2>
            <dl class="mt-4 space-y-2"><dt class="text-muted-foreground text-sm">Name</dt><dd>{{ $person->name }}</dd><dt class="text-muted-foreground text-sm">Email</dt><dd>{{ $person->email }}</dd></dl>
            <p class="text-muted-foreground mt-4 text-sm">Contact an administrator to change your name or email. Application preferences and report settings stay in each application.</p>
        </section>
        @if ($required === null)
            <section aria-labelledby="password-heading" class="rounded-xl border border-border bg-card p-6">
                <h2 id="password-heading" class="text-lg font-semibold">{{ $person->password_removed_at ? 'Set a password' : 'Change password' }}</h2>
                @if ($person->password_removed_at)
                    <p class="mt-2 text-sm">Password sign-in is off. Setting a password will turn it back on.</p>
                @endif
                <p class="text-muted-foreground mt-2 text-sm">Changing your password signs you out of provider sessions and revokes connected application tokens. Applications may keep their own session until they next check with this provider.</p>
                @if ($verifiedMethod)
                    <p class="mt-3 text-sm" role="status">You verified with {{ $verifiedMethod === 'passkey' ? 'your passkey' : 'an email code' }}. Set a new password within five minutes of signing in.</p>
                @endif
                @if (config('auth-manager.sign_in.verified_password_change') && !$person->isTestLogin())
                    <form class="mt-3 text-sm" method="post" action="{{ route('auth-manager.settings.password.verify') }}">
                        @csrf
                        {{ $verifiedMethod ? 'Verification expired?' : ($person->password_removed_at ? 'To set a password' : 'Forgot your password?') }}
                        <button type="submit" class="underline">Verify again with {{ config('auth-manager.sign_in.code_only') ? 'an email code or a passkey' : 'a passkey' }}</button>
                    </form>
                @endif
                @if (!$person->password_removed_at || $verifiedMethod)
                <div id="account-settings-mount" data-verified="{{ $verifiedMethod }}" data-password-min-length="{{ config('auth-manager.password_min_length') }}" data-password-url="{{ route('auth-manager.settings.password') }}" data-login-url="{{ route('auth-manager.login') }}"></div>
                <noscript><p class="mt-4">Enable JavaScript to change your password.</p></noscript>
                @endif
                @if ($offerPasswordless)
                    <div class="mt-6 space-y-2 border-t border-border pt-4 text-sm">
                        <h3 class="font-semibold">Go passwordless</h3>
                        @error('confirm_removal')<p role="alert" class="text-destructive">{{ $message }}</p>@enderror
                        @if (!$enrolled)
                            <p>Add a passkey below to sign in without a password. Keep access to your verified email for recovery.</p>
                        @elseif ($verifiedMethod !== 'passkey')
                            <p>Use <strong>Verify again</strong> above and sign in with your passkey to remove your password.</p>
                        @else
                            <p>Sign in with a passkey or an email code. Removing the password signs you out everywhere and revokes application tokens. You can set a new password later.</p>
                            <form method="post" action="{{ route('auth-manager.settings.password.remove') }}" class="space-y-3">
                                @csrf
                                @method('DELETE')
                                <label class="flex items-center gap-2"><input name="confirm_removal" type="checkbox" value="1" required> I can access {{ $person->email }} for recovery.</label>
                                <x-ui.button type="submit" variant="outline">Remove password and sign out</x-ui.button>
                            </form>
                        @endif
                    </div>
                @endif
            </section>
        @endif
        <section aria-labelledby="passkeys-heading" class="rounded-xl border border-border bg-card p-6">
            <h2 id="passkeys-heading" class="text-lg font-semibold">Passkeys</h2>
            <p class="text-muted-foreground my-3 text-sm">Passkeys belong to the domain where you register them. They are never copied between providers. @if ($required)Check your recovery options below before removing a passkey.@else {{ $person->password_removed_at ? 'Add another passkey or set a password before removing the last one.' : 'Keep access to your email or password before removing a passkey.' }} A passkey sign-in may require signing in again on your next visit.@endif</p>
            <x-ui.button :href="route('auth-manager.settings.passkeys')" variant="outline">Manage passkeys</x-ui.button>
        </section>
        @if ($linkedIdentities !== null)
            <section aria-labelledby="linked-identities-heading" class="rounded-xl border border-border bg-card p-6" data-test="linked-identities">
                <h2 id="linked-identities-heading" class="text-lg font-semibold">Linked sign-in</h2>
                <p class="text-muted-foreground mt-2 text-sm">Your email address is {{ $person->email_verified_at ? 'verified by this Auth Manager' : 'unverified here' }}. Linking another provider leaves your local email and access unchanged.</p>
                @if ($emergency)
                    <p class="mt-2 text-sm">This emergency administrator account always signs in locally and cannot link another provider.</p>
                @elseif ($required === null)
                    <p class="mt-2 text-sm">To link a provider, select it while signed out and sign in here to confirm. Contact an administrator to unlink.</p>
                @else
                    <p class="mt-2 text-sm">Contact an administrator to change your linked identity.</p>
                @endif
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
                            <li class="text-sm"><span class="font-medium">{{ $linked['provider']['display_name'] ?? 'Removed provider' }}</span> <span class="text-muted-foreground">linked {{ $linked['linked_at'] }} · {{ $linked['verification_source'] === 'administrator' ? 'Approved by an administrator' : 'Confirmed by upstream sign-in' }}</span></li>
                        @endforeach
                    </ul>
                @endif
            </section>
            <section aria-labelledby="methods-heading" class="rounded-xl border border-border bg-card p-6 text-sm" data-test="sign-in-readiness">
                <h2 id="methods-heading" class="text-lg font-semibold">Sign-in and recovery</h2>
                @if ($required !== null)
                    <p class="mt-3">Sign-in through {{ $required->provider->display_name }} is required. Passwords and password resets are unavailable.</p>
                    @if (! $upstreamLinked)
                        <p class="mt-2">The required provider is not linked. Contact an administrator.</p>
                    @elseif (! $required->provider->enabled)
                        <p class="mt-2">Your administrator has disabled the required provider.</p>
                    @endif
                    @if ($passkeyFallback)
                        <p class="mt-2">{{ $enrolled ? 'A recovery passkey is enrolled and available now.' : 'You can use a recovery passkey once you enroll one.' }}</p>
                    @elseif (in_array(\BWH\AuthManager\Models\SignInRule::FALLBACK_PASSKEY, $required->fallback_methods ?? [], true))
                        <p class="mt-2">{{ $enrolled ? 'Your passkey is ready for a declared outage.' : 'Enroll a recovery passkey before an outage.' }}</p>
                    @endif
                    @if ($codeFallback)
                        <p class="mt-2">Email code recovery is available now. It provides single-factor sign-in only.</p>
                    @elseif (! $passkeyFallback || ! $enrolled)
                        <p class="mt-2">No local recovery method is available now. Contact an administrator if you cannot sign in.</p>
                    @endif
                @else
                    <p class="mt-3">Local sign-in supports @if ($person->password_removed_at)your passkeys{{ config('auth-manager.sign_in.code_only') ? ' or an email code' : '' }}@else{{ config('auth-manager.sign_in.code_after_password') ? 'a password followed by an email code' : 'a password' }}{{ config('auth-manager.sign_in.code_only') ? ' or an email code alone' : '' }}@endif.</p>
                    <p class="mt-2">{{ $enrolled ? 'A passkey is enrolled.' : 'No passkey is enrolled.' }}</p>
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
        @if ($required === null)
            <section aria-labelledby="recovery-heading">
                <h2 id="recovery-heading" class="text-lg font-semibold">Trouble signing in?</h2>
                <p class="text-muted-foreground mt-2 text-sm">
                    @if (config('auth-manager.sign_in.password_reset'))
                        If you forgot your password, you can reset it from the sign-in page using your account email.
                    @else
                        @if (config('auth-manager.sign_in.code_only'))
                            Use an emailed sign-in code from the sign-in page if you can access your account email.
                        @endif
                        @unless (config('auth-manager.sign_in.verified_password_change'))
                            If you forgot your password, an administrator must reset it.
                        @endunless
                    @endif
                    If you cannot access your email, contact an administrator. Name and email changes are administrator-managed.
                </p>
                <a href="{{ route('auth-manager.login') }}" class="mt-3 inline-block text-sm underline">Go to sign in</a>
            </section>
        @endif
    </main>
@endsection

@push('scripts')
    @vite(['resources/js/account-settings.tsx'])
@endpush
