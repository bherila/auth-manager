@extends('layouts.shell')

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('title', 'Account and security')

{{--
    One page for everything about how this person signs in (docs/account-security.md): a header,
    one sign-in-again bar, a summary, then each method. Trusted browsers stay editable without a
    fresh sign-in, since removing trust only narrows access.
--}}
@section('page')
    @php
        $codeOnly = (bool) config('auth-manager.sign_in.code_only');
        $passwordOn = $required === null && ! $person->password_removed_at;
        $linkedNames = collect($linkedIdentities ?? [])->map(fn (array $linked): string => $linked['provider']['display_name'] ?? 'Removed provider')->all();
        $initial = mb_strtoupper(mb_substr($person->name !== '' ? $person->name : $person->email, 0, 1));
    @endphp
    <main class="mx-auto max-w-2xl space-y-6 px-4 py-10">
        <header class="space-y-4">
            <h1 class="text-2xl font-semibold tracking-tight">Account and security</h1>
            <div class="flex items-center gap-3" data-test="account-profile">
                <span class="bg-muted text-muted-foreground flex size-11 shrink-0 items-center justify-center rounded-full text-sm font-semibold" aria-hidden="true">{{ $initial }}</span>
                <div class="min-w-0">
                    <p class="truncate font-medium">{{ $person->name }}</p>
                    <p class="text-muted-foreground text-sm">
                        <span class="break-all">{{ $person->email }}</span>
                        · {{ $person->email_verified_at ? 'Confirmed' : 'Not confirmed' }}
                        · Contact an administrator to change your name or address
                    </p>
                </div>
            </div>
            @if (config('auth-manager.management_agent') && !$person->isTestLogin())
                <a class="text-sm underline" href="{{ route('auth-manager.management.settings') }}">Manage an agent connection</a>
            @endif
            @if ($agents)
                <p class="flex flex-wrap gap-x-4 gap-y-2 text-sm" data-test="api-access">
                    <a class="underline" href="{{ route('auth-manager.agents.connections') }}">Connected agents</a>
                    @if ($personalTokens)
                        <a class="underline" href="{{ route('auth-manager.api-tokens.index') }}">API tokens</a>
                    @endif
                </p>
            @endif
        </header>

        {{-- passkey-management.tsx renders the sign-in-again bar here, for everything on this page that needs it. --}}
        <div id="sign-in-again-mount"></div>

        <section aria-labelledby="summary-heading" class="rounded-xl border border-border bg-card p-6 text-sm" data-test="sign-in-readiness">
            <h2 id="summary-heading" class="text-lg font-semibold">How you sign in</h2>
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
                <ul class="mt-3 flex flex-wrap gap-2" role="list">
                    <li class="rounded-full border border-border px-3 py-1">{{ $passkeyCount === 0 ? 'No passkeys' : ($passkeyCount === 1 ? '1 passkey' : $passkeyCount.' passkeys') }}</li>
                    @if ($passwordOn)
                        <li class="rounded-full border border-border px-3 py-1">{{ config('auth-manager.sign_in.code_after_password') ? 'Password, then an email code' : 'Password' }}</li>
                    @else
                        <li class="text-muted-foreground rounded-full border border-dashed border-border px-3 py-1">No password</li>
                    @endif
                    @if ($codeOnly)
                        <li class="rounded-full border border-border px-3 py-1">Email code</li>
                    @endif
                    @if ($linkedIdentities !== null)
                        <li class="rounded-full border border-border px-3 py-1 {{ $linkedNames === [] ? 'text-muted-foreground border-dashed' : '' }}">{{ $linkedNames === [] ? 'Not linked to another sign-in' : 'Linked to '.implode(', ', $linkedNames) }}</li>
                    @endif
                </ul>
                <p class="text-muted-foreground mt-4" data-test="account-recovery">
                    Lost access?
                    @if (config('auth-manager.sign_in.password_reset') && $passwordOn)
                        Reset your password from the <a href="{{ route('auth-manager.login') }}" class="underline">sign-in page</a>.
                    @elseif ($codeOnly)
                        Use an emailed code from the <a href="{{ route('auth-manager.login') }}" class="underline">sign-in page</a>.
                    @endif
                    If you can't reach {{ $person->email }}, a provider administrator can help.
                </p>
            @endif
        </section>

        {{-- PasskeySection draws its own card, so this section adds none. --}}
        <section id="passkeys" aria-labelledby="passkeys-heading" class="scroll-mt-20 space-y-2">
            <h2 id="passkeys-heading" class="sr-only">Passkeys</h2>
            <div id="passkey-management-mount">
                <div class="bg-card border-border h-48 animate-pulse rounded-xl border" aria-hidden="true"></div>
            </div>
            <noscript><p class="text-sm">Enable JavaScript to manage passkeys.</p></noscript>
            <p class="text-muted-foreground px-1 text-xs">Passkeys belong to the domain where you register them. They are never copied between providers. @if ($required)Check your recovery options above before removing a passkey.@else {{ $person->password_removed_at ? 'Add another passkey or set a password before removing the last one.' : 'Keep access to your email or password before removing a passkey.' }}@endif</p>
        </section>

        @if ($required === null)
            <section aria-labelledby="password-heading" class="rounded-xl border border-border bg-card p-6">
                <h2 id="password-heading" class="text-lg font-semibold">{{ $person->password_removed_at ? 'Set a password' : 'Password' }}</h2>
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
                        <button type="submit" class="underline">Verify again with {{ $codeOnly ? 'an email code or a passkey' : 'a passkey' }}</button>
                    </form>
                @endif
                @if (!$person->password_removed_at || $verifiedMethod)
                <h3 class="mt-4 text-sm font-semibold">{{ $person->password_removed_at ? 'New password' : 'Change password' }}</h3>
                <div id="account-settings-mount" data-verified="{{ $verifiedMethod }}" data-password-min-length="{{ config('auth-manager.password_min_length') }}" data-password-url="{{ route('auth-manager.settings.password') }}" data-login-url="{{ route('auth-manager.login') }}"></div>
                <noscript><p class="mt-4">Enable JavaScript to change your password.</p></noscript>
                @endif
                @if ($offerPasswordless)
                    <div class="mt-6 space-y-2 border-t border-border pt-4 text-sm">
                        <h3 class="font-semibold">Remove your password</h3>
                        @error('confirm_removal')<p role="alert" class="text-destructive">{{ $message }}</p>@enderror
                        @if (!$enrolled)
                            <p>Add a passkey above to sign in without a password. Keep access to your verified email for recovery.</p>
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
        @endif

        @if ($trustedDevices !== null)
            <section aria-labelledby="trusted-devices-heading" class="rounded-xl border border-border bg-card p-6">
                <h2 id="trusted-devices-heading" class="text-lg font-semibold">Trusted browsers{{ $trustedDevices->isEmpty() ? '' : ' · '.$trustedDevices->count() }}</h2>
                <p class="text-muted-foreground mt-2 text-sm">These browsers can sign in with your password and skip the emailed code. An application that asks for a second factor still gets the code, and so does managing passkeys. Changing or resetting your password removes them all. Stopping trust doesn't sign that browser out.</p>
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
                                    <p class="font-medium">@if ($entry['current'])This browser · @endif{{ $entry['device']->label() }}</p>
                                    <p class="text-muted-foreground">Skips the emailed code until {{ $entry['device']->expires_at->toFormattedDateString() }}. Added {{ $entry['device']->created_at->toFormattedDateString() }}, last used {{ $entry['device']->last_used_at?->toFormattedDateString() ?? 'never' }}.</p>
                                </div>
                                <form method="POST" action="{{ route('auth-manager.settings.trusted-devices.destroy', ['device' => $entry['device']->getKey()]) }}">
                                    @csrf
                                    @method('DELETE')
                                    <x-ui.button type="submit" variant="outline" size="sm">Stop trusting</x-ui.button>
                                </form>
                            </li>
                        @endforeach
                    </ul>
                    <form method="POST" action="{{ route('auth-manager.settings.trusted-devices.destroy-all') }}" class="mt-4">
                        @csrf
                        @method('DELETE')
                        <x-ui.button type="submit" variant="outline">Stop trusting all</x-ui.button>
                    </form>
                @endif
            </section>
        @endif
    </main>
@endsection

@push('scripts')
    @vite(['resources/js/account-settings.tsx', 'resources/js/passkey-management.tsx'])
@endpush
