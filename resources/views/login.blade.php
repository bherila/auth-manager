@extends('layouts.app')
@use('BWH\AuthManager\Support\Duration')
@use('BWH\AuthManager\Support\RichText')

@section('title', __('Sign in'))

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

{{-- DOM contract shared with resources/js/auth/login-dom.ts. The React islands
     enhance this server-rendered page and only ever touch the ids below:

       password-login       wrapper hidden while the emailed-code step is shown
       password-login-form  native POST /login form; submitting aborts passkey autofill
       email / password / remember   the inputs every sign-in method reads
       password-toggle      show/hide password button, hidden until JS runs
       forgot-password      "Forgot password?" button, hidden until JS runs. Replaced by a plain
                            link to the reset page on an instance that allows self-service reset
       login-error          server-side error block referenced by aria-describedby
       sign-up-links        links to the sign-up page of each application offered; server-only
       passkey-login-mount / email-code-login-mount   React roots

     After a password is accepted on an instance that requires a code, this page
     shows only the code step: email-code-login-mount carries data-attempt-token and
     data-email, and <noscript> offers the same step as a plain form.

     During a re-authentication that names methods, only those are rendered, so any of
     these ids can be absent.

     Routing (docs/federation.md), only while federation is on and a sign-in rule is enabled:
       password-login-form  carries data-route-url and data-continue-url; login-route.ts asks which
                            provider the typed address uses and, if any, hides and disables
                            password-row, hides remember-row (an upstream sign-in doesn't use it),
                            shows route-notice and turns password-submit into
                            "Continue with <provider>" (formaction data-continue-url, start=1).
                            use-password brings the row back where the rule allows a password.
                            Where the address's rule refuses an emailed code, the code island hides its
                            request button and forgot-password.
       change-email         back to the first step from a routed one
       federation-start-form  "Continue with <provider>" for a routed address
       federation-error     why an upstream sign-in didn't complete

     The password form must keep working with JavaScript disabled. --}}

@section('content')
    <main class="mx-auto flex flex-1 w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        @unless (app(\BWH\AuthManager\Support\DeploymentBranding::class)->enabled())
            <p class="text-muted-foreground mb-3 text-center text-sm font-medium">{{ config('app.name') }}</p>
        @endunless

        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8">
            <h1 class="text-2xl font-semibold tracking-tight">{{ __('Sign in') }}</h1>

            @if (($minimumSignIn ?? null) !== null)
                <p class="text-muted-foreground mt-2 text-sm">
                    @if (in_array('password', $offeredMethods ?? [], true))
                        {{ RichText::of(':application needs a password and an emailed code, or a passkey.', ['application' => RichText::isolate($minimumSignIn['application'])]) }}
                    @else
                        {{ RichText::of(':application needs a sign-in with a passkey.', ['application' => RichText::isolate($minimumSignIn['application'])]) }}
                    @endif
                    @if (auth()->guest() && ($federation['mode'] ?? null) !== 'required')
                        <a class="underline" href="{{ route('auth-manager.login', ['add_passkey' => 1]) }}">{{ __('No passkey yet? Sign in another way to add one.') }}</a>
                    @endif
                </p>
            @elseif ($reauthenticating ?? false)
                <p class="text-muted-foreground mt-2 text-sm">{{ __('Sign in again to continue.') }}</p>
            @endif

            @isset($passwordChallenge)
                @if ($passwordChallenge['recovery'])
                    <p role="status" class="border-border bg-muted mt-4 rounded-md border px-3 py-2 text-sm">{{ __('Password reset. Enter the emailed code to finish signing in.') }}</p>
                @endif
                <div
                    id="email-code-login-mount"
                    class="mt-6"
                    data-attempt-token="{{ $passwordChallenge['attempt_token'] }}"
                    data-email="{{ $passwordChallenge['email'] }}"
                    @if ($passwordChallenge['trust_days'] !== null) data-trust-days="{{ $passwordChallenge['trust_days'] }}" @endif
                ></div>

                <noscript>
                    <div class="mt-6 space-y-4">
                        <p class="text-muted-foreground text-sm">
                            {{ __('We sent :email a 6-digit code. It expires in :duration.', ['email' => $passwordChallenge['email'], 'duration' => Duration::minutes(15)]) }}
                        </p>
                        @error('code')
                            <div role="alert" class="border-destructive/40 bg-destructive/10 text-destructive rounded-md border px-3 py-2 text-sm">
                                {{ $message }}
                            </div>
                        @enderror
                        <form method="POST" action="{{ \BWH\AuthManager\Support\Mount::path('/api/auth/two-factor/verify') }}" class="space-y-4">
                            @csrf
                            <input type="hidden" name="attempt_token" value="{{ $passwordChallenge['attempt_token'] }}" />
                            <div class="space-y-2">
                                <x-ui.label for="noscript-code">{{ __('Verification code') }}</x-ui.label>
                                <x-ui.input
                                    id="noscript-code"
                                    name="code"
                                    inputmode="numeric"
                                    pattern="[0-9]{6}"
                                    maxlength="6"
                                    autocomplete="one-time-code"
                                    required
                                />
                            </div>
                            @if ($passwordChallenge['trust_days'] !== null)
                                <label for="noscript-trust-device" class="flex min-h-6 cursor-pointer items-center gap-2 text-sm">
                                    <input type="checkbox" id="noscript-trust-device" name="trust_device" value="1" class="border-input accent-primary size-4 rounded" />
                                    {{ __("Don't ask for a code on this browser for :duration", ['duration' => Duration::days((int) $passwordChallenge['trust_days'])]) }}
                                </label>
                            @endif
                            <x-ui.button type="submit" size="lg" class="w-full">{{ __('Verify and sign in') }}</x-ui.button>
                        </form>
                        <form method="POST" action="{{ route('auth-manager.login.challenge.cancel') }}">
                            @csrf
                            <x-ui.button type="submit" variant="link">{{ __('Start over') }}</x-ui.button>
                        </form>
                    </div>
                </noscript>
            @else
            @php
                $federationStep = $federation['step'] ?? null;
            @endphp

            @if ($federationStep === 'link')
                <div role="status" class="border-border bg-muted mt-4 rounded-md border px-3 py-2 text-sm">
                    <p>
                        {{ isset($federation['provider'])
                            ? __("Your :provider account, :email, isn't linked to an account here yet. Sign in to your account here to link it.", ['provider' => $federation['provider'], 'email' => $federation['email']])
                            : __("Your other account, :email, isn't linked to an account here yet. Sign in to your account here to link it.", ['email' => $federation['email']]) }}
                    </p>
                    <form method="POST" action="{{ route('auth-manager.login.federation.link.cancel') }}" class="mt-1">
                        @csrf
                        <x-ui.button type="submit" variant="link" size="sm" class="h-auto px-0">{{ __("Don't link") }}</x-ui.button>
                    </form>
                </div>
            @elseif (in_array($federationStep, ['local', 'upstream'], true))
                <div class="mt-4 flex items-center justify-between gap-2 text-sm">
                    <span class="min-w-0 truncate">{{ $federation['email'] }}</span>
                    <form method="POST" action="{{ route('auth-manager.login.change-email') }}">
                        @csrf
                        <x-ui.button id="change-email" type="submit" variant="link" size="sm" class="h-auto px-0">{{ __('Change email') }}</x-ui.button>
                    </form>
                </div>
            @endif

            @error('federation')
                <div id="federation-error" role="alert" class="border-destructive/40 bg-destructive/10 text-destructive mt-4 rounded-md border px-3 py-2 text-sm">
                    {{ $message }}
                </div>
            @enderror

            @if ($federationStep === 'upstream')
                @if ($federation['available'])
                    <form id="federation-start-form" method="POST" action="{{ route('auth-manager.login.federation.start') }}" class="mt-6">
                        @csrf
                        <x-ui.button type="submit" size="lg" class="w-full">{{ __('Continue with :provider', ['provider' => $federation['provider']]) }}</x-ui.button>
                    </form>
                @else
                    <p role="status" class="text-muted-foreground mt-6 text-sm">{{ __(":provider isn't available right now. Use another way to sign in.", ['provider' => $federation['provider']]) }}</p>
                @endif
                @if ($federation['available'] && $offeredMethods !== [])
                    <div class="mt-6 flex items-center gap-3" aria-hidden="true">
                        <hr class="border-border flex-1" />
                        <span class="text-muted-foreground text-xs font-medium tracking-wide uppercase">{{ __('or') }}</span>
                        <hr class="border-border flex-1" />
                    </div>
                @endif
            @endif

            @if (($federation['mode'] ?? null) === 'required')
                <p role="status" class="text-muted-foreground mt-3 text-sm">
                    @if ($offeredMethods === [])
                        {{ __('Your organization requires its sign-in service. Contact your administrator if you need help.') }}
                    @else
                        {{ __('Use one of the recovery methods below. An emailed code only permits website sign-in.') }}
                    @endif
                </p>
            @elseif (($offeredMethods ?? null) === null || in_array('password', $offeredMethods, true))
                <p class="text-muted-foreground mt-1 text-sm">{{ __('Use a passkey, or your email and password.') }}</p>
            @endif

            {{-- Passkey (React island). The placeholder matches the mounted button's
                 height so the card does not jump when the bundle hydrates. --}}
            @php
                $offers = static fn (string $method): bool => ($offeredMethods ?? null) === null || in_array($method, $offeredMethods, true);
            @endphp

            @if ($offers('passkey'))
            <div id="passkey-login-mount" class="mt-6" data-related-rps="{{ json_encode($relatedPasskeyRps) }}">
                <div class="bg-muted h-10 w-full rounded-md motion-safe:animate-pulse" aria-hidden="true"></div>
            </div>
            @endif

            @if ($offers('passkey') && ($offers('password') || $offers('code')))
            <div class="my-6 flex items-center gap-3" aria-hidden="true">
                <hr class="border-border flex-1" />
                <span class="text-muted-foreground text-xs font-medium tracking-wide uppercase">{{ __('or') }}</span>
                <hr class="border-border flex-1" />
            </div>
            @endif

            @php
                // Route as you type (docs/federation.md, "Signing in"): only where an address can still change route.
                $routing = in_array($federationStep, ['email', 'local'], true) && $offers('password');
                $hasError = $errors->has('email');
                $emailPrefilled = old('email', '') !== '' || in_array($federationStep, ['local', 'upstream'], true);
            @endphp

            @if ($offers('password') || $offers('code'))
            <div id="password-login" @class(["mt-6" => ! $offers("passkey")])>
                @if (session('status'))
                    <div role="status" class="border-border bg-muted mb-4 rounded-md border px-3 py-2 text-sm">
                        {{ session('status') }}
                    </div>
                @endif

                @if ($hasError)
                    <div
                        id="login-error"
                        role="alert"
                        class="border-destructive/40 bg-destructive/10 text-destructive mb-4 rounded-md border px-3 py-2 text-sm"
                    >
                        {{ $errors->first('email') }}
                    </div>
                @endif

                {{-- Without a password, associate the address with the code island's form.
                     Enter and the code button must request the same recovery method. --}}
                @if ($offers('password'))
                <form id="password-login-form" method="POST" action="{{ route('auth-manager.login') }}" class="space-y-4"
                    @if ($routing) data-route-url="{{ route('auth-manager.login.route') }}" data-continue-url="{{ route('auth-manager.login.continue') }}" @endif>
                    @csrf
                    @if (request()->boolean('emergency'))
                        <input type="hidden" name="emergency" value="1" />
                    @endif
                @endif

                    <div class="space-y-2">
                        <x-ui.label for="email">{{ __('Email') }}</x-ui.label>
                        <x-ui.input
                            type="email"
                            id="email"
                            name="email"
                            :form="$offers('password') ? null : 'email-code-request-form'"
                            :value="old('email', in_array($federationStep, ['local', 'upstream'], true) ? $federation['email'] : null)"
                            required
                            autocomplete="username webauthn"
                            inputmode="email"
                            autocapitalize="none"
                            spellcheck="false"
                            :autofocus="! $emailPrefilled"
                            :aria-invalid="$hasError ? 'true' : null"
                            :aria-describedby="$hasError ? 'login-error' : null"
                        />
                    </div>

                    @if ($offers('password'))
                    <div id="password-row" class="space-y-2">
                        <div class="flex items-center justify-between gap-2">
                            <x-ui.label for="password">{{ __('Password') }}</x-ui.label>
                            @if (config('auth-manager.sign_in.password_reset'))
                                <a href="{{ route('auth-manager.password.request') }}" class="text-sm underline">{{ __('Forgot password?') }}</a>
                            @else
                                <x-ui.button id="forgot-password" variant="link" size="sm" class="h-auto px-0" hidden>
                                    {{ __('Forgot password?') }}
                                </x-ui.button>
                            @endif
                        </div>
                        <div class="relative">
                            <x-ui.input
                                type="password"
                                id="password"
                                name="password"
                                required
                                autocomplete="current-password"
                                class="pe-16"
                                :autofocus="$emailPrefilled"
                                :aria-invalid="$hasError ? 'true' : null"
                                :aria-describedby="$hasError ? 'login-error' : null"
                            />
                            <x-ui.button
                                id="password-toggle"
                                variant="ghost"
                                size="sm"
                                class="absolute inset-y-0 end-1 my-auto h-7 px-2 text-xs"
                                aria-controls="password"
                                aria-label="{{ __('Show password') }}"
                                hidden
                            >
                                {{ __('Show') }}
                            </x-ui.button>
                        </div>
                    </div>
                    @if ($routing)
                        {{-- login-route.ts: takes the password row's place when the address signs in elsewhere. --}}
                        <div id="route-notice" role="status" aria-live="polite" class="border-border bg-muted rounded-md border px-3 py-2 text-sm" hidden></div>
                    @endif

                    <label id="remember-row" for="remember" class="flex min-h-6 cursor-pointer items-center gap-2 text-sm">
                        <input
                            type="checkbox"
                            id="remember"
                            name="remember"
                            value="1"
                            @checked(old('remember'))
                            class="border-input accent-primary size-4 rounded"
                        />
                        {{ __('Keep me signed in') }}
                    </label>

                    <x-ui.button id="password-submit" type="submit" size="lg" class="w-full">{{ __('Sign in') }}</x-ui.button>
                    @if ($routing)
                        <button id="use-password" type="button" class="text-muted-foreground block w-full text-center text-sm underline" hidden>{{ __('Use a password instead') }}</button>
                    @endif
                </form>
                @endif
            </div>
            @endif

            {{-- Emailed sign-in code (React island). Mounted outside #password-login so it
                 stays visible while that section is hidden during the code step. --}}
            @if (config('auth-manager.sign_in.code_only') && $offers('code'))
                <div id="email-code-login-mount" class="mt-3">
                    <div class="bg-muted h-10 w-full rounded-md motion-safe:animate-pulse" aria-hidden="true"></div>
                </div>
            @endif
            @endisset

            {{-- Only applications whose operator opened sign-up (docs/application-registration.md). --}}
            @if (($signUpApplications ?? []) !== [])
                <p id="sign-up-links" class="text-muted-foreground mt-6 text-center text-sm">
                    @if (count($signUpApplications) === 1)
                        {{ __('New to :application?', ['application' => $signUpApplications[0]->name]) }}
                        <a href="{{ route('auth-manager.sign-up.show', ['application' => $signUpApplications[0]->key]) }}" class="text-foreground font-medium underline">{{ __('Create an account') }}</a>
                    @else
                        {{ __("Don't have an account? Create one for:") }}
                        @foreach ($signUpApplications as $signUpApplication)
                            <a href="{{ route('auth-manager.sign-up.show', ['application' => $signUpApplication->key]) }}" class="text-foreground font-medium underline">{{ $signUpApplication->name }}</a>@if (! $loop->last),@endif
                        @endforeach
                    @endif
                </p>
            @endif

            @if (app()->environment('local'))
                <section aria-labelledby="dev-login-heading" class="border-border mt-6 border-t pt-4">
                    <h2 id="dev-login-heading" class="text-muted-foreground text-xs font-semibold tracking-wide uppercase">
                        {{ __('Development only') }}
                    </h2>
                    <form method="POST" action="{{ route('auth-manager.login.dev.by-id') }}" class="mt-2">
                        @csrf
                        <input type="hidden" name="user_id" value="1" />
                        <x-ui.button type="submit" variant="secondary" class="w-full">{{ __('Sign in as user #1 (dev)') }}</x-ui.button>
                    </form>
                </section>
            @endif
        </div>
    </main>
@endsection

@push('scripts')
    @vite(['resources/js/login.tsx'])
@endpush
