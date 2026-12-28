@extends('layouts.shell')
@use('BWH\AuthManager\Support\RichText')

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('title', __('Account and security'))

{{--
    One page for everything about how this person signs in (docs/account-security.md): a header,
    one sign-in-again bar, a summary, then each method. Trusted browsers stay editable without a
    fresh sign-in, since removing trust only narrows access.
--}}
@section('page')
    @php
        $codeOnly = (bool) config('auth-manager.sign_in.code_only');
        $passwordOn = $required === null && ! $person->password_removed_at;
        $linkedNames = collect($linkedIdentities ?? [])->map(fn (array $linked): string => $linked['provider']['display_name'] ?? __('Removed provider'))->all();
        $initial = mb_strtoupper(mb_substr($person->name !== '' ? $person->name : $person->email, 0, 1));
    @endphp
    <main class="mx-auto max-w-2xl space-y-6 px-4 py-10">
        <header class="space-y-4">
            <h1 class="ui-page-title">{{ __('Account and security') }}</h1>
            <div class="flex items-center gap-3" data-test="account-profile">
                <span class="bg-muted text-muted-foreground flex size-11 shrink-0 items-center justify-center rounded-full text-sm font-semibold" aria-hidden="true">{{ $initial }}</span>
                <div class="min-w-0">
                    <p class="truncate font-medium">{{ $person->name }}</p>
                    <p class="text-muted-foreground text-sm">
                        <span class="break-all">{{ $person->email }}</span>
                        · {{ $person->email_verified_at ? __('Confirmed') : __('Not confirmed') }}
                        · {{ __('Contact an administrator to change your name or address') }}
                    </p>
                </div>
            </div>
            @if (config('auth-manager.management_agent') && !$person->isTestLogin())
                <a class="text-sm underline" href="{{ route('auth-manager.management.settings') }}">{{ __('Manage an agent connection') }}</a>
            @endif
            @if ($agents)
                <p class="flex flex-wrap gap-x-4 gap-y-2 text-sm" data-test="api-access">
                    <a class="underline" href="{{ route('auth-manager.agents.connections') }}">{{ __('Connected agents') }}</a>
                    @if ($personalTokens)
                        <a class="underline" href="{{ route('auth-manager.api-tokens.index') }}">{{ __('API tokens') }}</a>
                    @endif
                </p>
            @endif
        </header>

        {{-- passkey-management.tsx renders the sign-in-again bar here, for everything on this page that needs it. --}}
        <div id="sign-in-again-mount"></div>

        <section aria-labelledby="summary-heading" class="rounded-xl border border-border bg-card p-6 text-sm" data-test="sign-in-readiness">
            <h2 id="summary-heading" class="text-lg font-semibold">{{ __('How you sign in') }}</h2>
            @if ($required !== null)
                <p class="mt-3">{{ __('Sign-in through :provider is required. Passwords and password resets are unavailable.', ['provider' => $required->provider->display_name]) }}</p>
                @if (! $upstreamLinked)
                    <p class="mt-2">{{ __('The required provider is not linked. Contact an administrator.') }}</p>
                @elseif (! $required->provider->enabled)
                    <p class="mt-2">{{ __('Your administrator has disabled the required provider.') }}</p>
                @endif
                @if ($passkeyFallback)
                    <p class="mt-2">{{ $enrolled ? __('A recovery passkey is enrolled and available now.') : __('You can use a recovery passkey once you enroll one.') }}</p>
                @elseif (in_array(\BWH\AuthManager\Models\SignInRule::FALLBACK_PASSKEY, $required->fallback_methods ?? [], true))
                    <p class="mt-2">{{ $enrolled ? __('Your passkey is ready for a declared outage.') : __('Enroll a recovery passkey before an outage.') }}</p>
                @endif
                @if ($codeFallback)
                    <p class="mt-2">{{ __('Email code recovery is available now. It provides single-factor sign-in only.') }}</p>
                @elseif (! $passkeyFallback || ! $enrolled)
                    <p class="mt-2">{{ __('No local recovery method is available now. Contact an administrator if you cannot sign in.') }}</p>
                @endif
            @else
                <ul class="mt-3 flex flex-wrap gap-2" role="list">
                    <li class="rounded-full border border-border px-3 py-1">{{ $passkeyCount === 0 ? __('No passkeys') : trans_choice(':count passkey|:count passkeys', $passkeyCount) }}</li>
                    @if ($passwordOn)
                        <li class="rounded-full border border-border px-3 py-1">{{ config('auth-manager.sign_in.code_after_password') ? __('Password, then an email code') : __('Password') }}</li>
                    @else
                        <li class="text-muted-foreground rounded-full border border-dashed border-border px-3 py-1">{{ __('No password') }}</li>
                    @endif
                    @if ($codeOnly)
                        <li class="rounded-full border border-border px-3 py-1">{{ __('Email code') }}</li>
                    @endif
                    @if ($linkedIdentities !== null)
                        <li class="rounded-full border border-border px-3 py-1 {{ $linkedNames === [] ? 'text-muted-foreground border-dashed' : '' }}">{{ $linkedNames === [] ? __('Not linked to another sign-in') : __('Linked to :providers', ['providers' => implode(', ', $linkedNames)]) }}</li>
                    @endif
                </ul>
                <p class="text-muted-foreground mt-4" data-test="account-recovery">
                    {{ __('Lost access?') }}
                    @if (config('auth-manager.sign_in.password_reset') && $passwordOn)
                        {{ RichText::of('Reset your password from the :sign_in_page.', ['sign_in_page' => RichText::link(route('auth-manager.login'), __('sign-in page'))]) }}
                    @elseif ($codeOnly)
                        {{ RichText::of('Use an emailed code from the :sign_in_page.', ['sign_in_page' => RichText::link(route('auth-manager.login'), __('sign-in page'))]) }}
                    @endif
                    {{ __("If you can't reach :email, a provider administrator can help.", ['email' => $person->email]) }}
                </p>
            @endif
        </section>

        {{-- PasskeySection draws its own card, so this section adds none. --}}
        <section id="passkeys" aria-labelledby="passkeys-heading" class="scroll-mt-20 space-y-2">
            <h2 id="passkeys-heading" class="sr-only">{{ __('Passkeys') }}</h2>
            <div id="passkey-management-mount">
                <div class="bg-card border-border h-48 animate-pulse rounded-xl border" aria-hidden="true"></div>
            </div>
            <noscript><p class="text-sm">{{ __('Enable JavaScript to manage passkeys.') }}</p></noscript>
            <p class="text-muted-foreground px-1 text-xs">{{ __('Passkeys belong to the domain where you register them. They are never copied between providers.') }}
                {{ match (true) {
                    $required !== null => __('Check your recovery options above before removing a passkey.'),
                    $person->password_removed_at !== null => __('Add another passkey or set a password before removing the last one.'),
                    default => __('Keep access to your email or password before removing a passkey.'),
                } }}</p>
        </section>

        @if ($required === null)
            <section aria-labelledby="password-heading" class="rounded-xl border border-border bg-card p-6">
                <h2 id="password-heading" class="text-lg font-semibold">{{ $person->password_removed_at ? __('Set a password') : __('Password') }}</h2>
                @if ($person->password_removed_at)
                    <p class="mt-2 text-sm">{{ __('Password sign-in is off. Setting a password will turn it back on.') }}</p>
                @endif
                <p class="text-muted-foreground mt-2 text-sm">{{ $verifiedMethod === 'email_code' ? __('Changing your password signs you out everywhere else and revokes connected application tokens. Applications may keep their own session until they next check with this provider.') : __('Changing your password signs you out of provider sessions and revokes connected application tokens. Applications may keep their own session until they next check with this provider.') }}</p>
                @if ($verifiedMethod)
                    <p class="mt-3 text-sm" role="status">{{ $verifiedMethod === 'passkey' ? __('You verified with your passkey. Set a new password within five minutes of signing in.') : __('You verified with an email code. Set a new password within five minutes of signing in.') }}</p>
                @endif
                @if (config('auth-manager.sign_in.verified_password_change') && !$person->isTestLogin())
                    <form class="mt-3 text-sm" method="post" action="{{ route('auth-manager.settings.password.verify') }}">
                        @csrf
                        {{ $verifiedMethod ? __('Verification expired?') : ($person->password_removed_at ? __('To set a password:') : __('Forgot your password?')) }}
                        <button type="submit" class="underline">{{ $codeOnly ? __('Verify again with an email code or a passkey') : __('Verify again with a passkey') }}</button>
                    </form>
                @endif
                @if (!$person->password_removed_at || $verifiedMethod)
                <h3 class="mt-4 text-sm font-semibold">{{ $person->password_removed_at ? __('New password') : __('Change password') }}</h3>
                <div id="account-settings-mount" data-verified="{{ $verifiedMethod }}" data-password-min-length="{{ config('auth-manager.password_min_length') }}" data-password-url="{{ route('auth-manager.settings.password') }}" data-login-url="{{ route('auth-manager.login') }}"></div>
                <noscript><p class="mt-4">{{ __('Enable JavaScript to change your password.') }}</p></noscript>
                @endif
                @if ($offerPasswordless)
                    <div class="mt-6 space-y-2 border-t border-border pt-4 text-sm">
                        <h3 class="font-semibold">{{ __('Remove your password') }}</h3>
                        @error('confirm_removal')<p role="alert" class="text-destructive">{{ $message }}</p>@enderror
                        @if (!$enrolled)
                            <p>{{ __('Add a passkey above to sign in without a password. Keep access to your verified email for recovery.') }}</p>
                        @elseif ($verifiedMethod !== 'passkey')
                            <p>{{ $codeOnly
                                ? RichText::of('Use :verify_again above and sign in with your passkey to remove your password.', ['verify_again' => RichText::strong(__('Verify again with an email code or a passkey'))])
                                : RichText::of('Use :verify_again above and sign in with your passkey to remove your password.', ['verify_again' => RichText::strong(__('Verify again with a passkey'))]) }}</p>
                        @else
                            <p>{{ __('Sign in with a passkey or an email code. Removing the password signs you out everywhere and revokes application tokens. You can set a new password later.') }}</p>
                            <form method="post" action="{{ route('auth-manager.settings.password.remove') }}" class="space-y-3">
                                @csrf
                                @method('DELETE')
                                <label class="flex items-center gap-2"><input name="confirm_removal" type="checkbox" value="1" required> {{ __('I can access :email for recovery.', ['email' => $person->email]) }}</label>
                                <x-ui.button type="submit" variant="outline">{{ __('Remove password and sign out') }}</x-ui.button>
                            </form>
                        @endif
                    </div>
                @endif
            </section>
        @endif

        @if ($linkedIdentities !== null)
            <section aria-labelledby="linked-identities-heading" class="rounded-xl border border-border bg-card p-6" data-test="linked-identities">
                <h2 id="linked-identities-heading" class="text-lg font-semibold">{{ __('Linked sign-in') }}</h2>
                <p class="text-muted-foreground mt-2 text-sm">{{ $person->email_verified_at ? __('Your email address is verified by this Auth Manager.') : __('Your email address is unverified here.') }} {{ __('Linking another provider leaves your local email and access unchanged.') }}</p>
                @if ($emergency)
                    <p class="mt-2 text-sm">{{ __('This emergency administrator account always signs in locally and cannot link another provider.') }}</p>
                @elseif ($required === null)
                    <p class="mt-2 text-sm">{{ __('To link a provider, select it while signed out and sign in here to confirm. Contact an administrator to unlink.') }}</p>
                @else
                    <p class="mt-2 text-sm">{{ __('Contact an administrator to change your linked identity.') }}</p>
                @endif
                @if (session('status'))
                    <p role="status" class="mt-3 text-sm">{{ session('status') }}</p>
                @endif
                @error('link')
                    <p role="alert" class="border-destructive/40 bg-destructive/10 text-destructive mt-3 rounded-md border px-3 py-2 text-sm">{{ $message }}</p>
                @enderror
                @if ($linkedIdentities === [])
                    <p class="mt-4 text-sm">{{ __('No other identity provider is linked to your account.') }}</p>
                @else
                    <ul class="mt-4 space-y-2">
                        @foreach ($linkedIdentities as $linked)
                            <li class="text-sm"><span class="font-medium">{{ $linked['provider']['display_name'] ?? __('Removed provider') }}</span> <span class="text-muted-foreground">· {{ __('Linked :date', ['date' => $linked['linked_at']]) }} · {{ $linked['verification_source'] === 'administrator' ? __('Approved by an administrator') : ($linked['linked_by'] === 'auto' ? __('Linked automatically at first sign-in') : __('Confirmed by upstream sign-in')) }}</span></li>
                        @endforeach
                    </ul>
                @endif
            </section>
        @endif

        {{-- Mounted in a host, the host's own setting decides (docs/localization.md). --}}
        @unless (\BWH\AuthManager\Support\Mount::embedded())
            <section aria-labelledby="language-heading" class="rounded-xl border border-border bg-card p-6" data-test="language-settings">
                <h2 id="language-heading" class="text-lg font-semibold">{{ __('Language') }}</h2>
                <p class="text-muted-foreground mt-2 text-sm">{{ __('These pages and the emails we send you use this language.') }}</p>
                <x-language-picker class="mt-3 -ms-2 flex justify-start" />
            </section>
        @endunless

        @if ($trustedDevices !== null)
            <section aria-labelledby="trusted-devices-heading" class="rounded-xl border border-border bg-card p-6">
                <h2 id="trusted-devices-heading" class="text-lg font-semibold">{{ __('Trusted browsers') }}{{ $trustedDevices->isEmpty() ? '' : ' · '.$trustedDevices->count() }}</h2>
                <p class="text-muted-foreground mt-2 text-sm">{{ __("These browsers can sign in with your password and skip the emailed code. An application that asks for a second factor still gets the code, and so does managing passkeys. Changing or resetting your password removes them all. Stopping trust doesn't sign that browser out.") }}</p>
                @if (session('trusted-devices-status'))
                    <p role="status" class="mt-3 text-sm">{{ session('trusted-devices-status') }}</p>
                @endif
                @if ($trustedDevices->isEmpty())
                    <p class="text-muted-foreground mt-4 text-sm">{{ __('No trusted browsers.') }}</p>
                @else
                    <ul class="mt-4 space-y-3">
                        @foreach ($trustedDevices as $entry)
                            <li class="flex items-center justify-between gap-4 rounded-md border border-border p-3">
                                <div class="min-w-0 text-sm">
                                    <p class="font-medium">@if ($entry['current']){{ __('This browser') }} · @endif{{ $entry['device']->label() }}</p>
                                    <p class="text-muted-foreground">{{ $entry['device']->last_used_at !== null
                                            ? __('Skips the emailed code until :until. Added :added, last used :used.', ['until' => $entry['device']->expires_at->isoFormat('ll'), 'added' => $entry['device']->created_at->isoFormat('ll'), 'used' => $entry['device']->last_used_at->isoFormat('ll')])
                                            : __('Skips the emailed code until :until. Added :added, never used.', ['until' => $entry['device']->expires_at->isoFormat('ll'), 'added' => $entry['device']->created_at->isoFormat('ll')]) }}</p>
                                </div>
                                <form method="POST" action="{{ route('auth-manager.settings.trusted-devices.destroy', ['device' => $entry['device']->getKey()]) }}">
                                    @csrf
                                    @method('DELETE')
                                    <x-ui.button type="submit" variant="outline" size="sm">{{ __('Stop trusting') }}</x-ui.button>
                                </form>
                            </li>
                        @endforeach
                    </ul>
                    <form method="POST" action="{{ route('auth-manager.settings.trusted-devices.destroy-all') }}" class="mt-4">
                        @csrf
                        @method('DELETE')
                        <x-ui.button type="submit" variant="outline">{{ __('Stop trusting all') }}</x-ui.button>
                    </form>
                @endif
            </section>
        @endif
    </main>
@endsection

@push('scripts')
    @vite(['resources/js/account-settings.tsx', 'resources/js/passkey-management.tsx'])
@endpush
