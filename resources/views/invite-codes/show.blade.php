@extends('layouts.app')
@use('BWH\AuthManager\Support\RichText')
@section('title', $link ? __('Your invitation') : __('Use an invite code'))
@section('content')
    <main class="mx-auto flex flex-1 w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8" data-test="invite-code-card">
            <h1 class="text-2xl font-semibold tracking-tight">{{ match (true) { ! $link => __('Use an invite code'), $application !== null => __('Join :application', ['application' => $application]), default => __('Your invitation') } }}</h1>

            <div class="mt-6 space-y-4">
                @if($result = session('invite_code_result'))
                    <div role="status" class="border-border bg-muted space-y-2 rounded-md border px-3 py-2 text-sm" data-test="invite-code-result">
                        <p>{{ match (true) {
                            $result['redeemed'] ?? false => __('Code redeemed. Open :application to see what it gives you.', ['application' => $result['application']]),
                            $result['already'] => __('You can already sign in to :application.', ['application' => $result['application']]),
                            default => __('You can now sign in to :application.', ['application' => $result['application']]),
                        } }}</p>
                    </div>
                    @if($result['launch_url'])<x-ui.button :href="$result['launch_url']" size="lg" class="w-full">{{ __('Open :application', ['application' => $result['application']]) }}</x-ui.button>@endif
                @elseif($sent = session('invite_code_sent'))
                    <p role="status" class="border-border bg-muted rounded-md border px-3 py-2 text-sm" data-test="invite-code-sent">
                        {{ RichText::of('We emailed an invitation to :application to :email. Open the link in it to finish; it proves the address is yours.', ['application' => $sent['application'], 'email' => RichText::strong($sent['email'])]) }}
                    </p>
                @endif
                @if($errors->any())
                    <ul role="alert" class="border-destructive/40 bg-destructive/10 text-destructive list-disc rounded-md border py-2 pe-3 ps-8 text-sm">
                        @foreach($errors->all() as $error)<li>{{ $error }}</li>@endforeach
                    </ul>
                @endif
                @if($link && $application === null)
                    @unless(session('invite_code_result'))<p data-test="invite-link-over">{{ __('This link can no longer be used. Ask the person who sent it for a new one.') }}</p>@endunless
                @elseif(! session('invite_code_result') || ! $link)
                <form method="post" action="{{ route('auth-manager.invite-codes.redeem') }}" class="space-y-4">
                    @csrf
                    @if($link)
                        <input type="hidden" name="code" value="{{ $code }}">
                    @else
                        <div class="space-y-2">
                            <x-ui.label for="invite-code">{{ __('Code') }}</x-ui.label>
                            <x-ui.input id="invite-code" type="text" name="code" required maxlength="64" autocomplete="off" autocapitalize="characters" spellcheck="false" :value="old('code', $code)" />
                        </div>
                    @endif
                    @if($signedIn)
                        <p class="text-muted-foreground text-sm">{{ $link ? __("You're signed in: the invitation applies to this account.") : __("You're signed in: the code applies to this account.") }}</p>
                        <x-ui.button type="submit" size="lg" class="w-full">{{ $link ? __('Join') : __('Use code') }}</x-ui.button>
                    @else
                        <div class="space-y-2">
                            <x-ui.label for="invite-code-email">{{ __('Your email') }}</x-ui.label>
                            <x-ui.input id="invite-code-email" type="email" name="email" required maxlength="255" autocomplete="email" :value="old('email')" />
                        </div>
                        <x-ui.button type="submit" size="lg" class="w-full">{{ __('Email me an invitation') }}</x-ui.button>
                        <p class="text-muted-foreground text-sm">{{ RichText::of("We'll email you a link. If you already have an account, you can also :sign_in first.", ['sign_in' => RichText::link($link ? route('auth-manager.invite-codes.sign-in', ['code' => $code]) : route('auth-manager.login'), __('sign in'), 'text-foreground underline')]) }}</p>
                    @endif
                </form>
                @endif
            </div>
        </div>
    </main>
@endsection
