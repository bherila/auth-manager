@extends('layouts.shell')

@section('title', __('Federation'))

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('page')
    <main class="mx-auto max-w-5xl space-y-6 px-4 py-8">
        <header>
            <h1 class="ui-page-title">{{ __('Federation') }}</h1>
            <p class="text-muted-foreground mt-2 text-sm">{{ __('Route sign-in to another identity provider. People and application access stay under local control.') }}</p>
        </header>
        <section aria-labelledby="limits-heading" class="bg-muted/40 border-border space-y-3 rounded-xl border p-5 text-sm">
            <h2 id="limits-heading" class="font-semibold">{{ __('Deployment limits') }} · {{ __('Locked') }}</h2>
            @unless ($deployment['enabled'])
                <p role="status">{{ __('Federation is off. Identity providers and sign-in rules are read-only.') }}</p>
            @endunless
            <dl class="grid gap-3 break-all sm:grid-cols-2">
                <div><dt class="text-muted-foreground">{{ __('Local issuer') }}</dt><dd>{{ $deployment['local_issuer'] }}</dd></div>
                <div><dt class="text-muted-foreground">{{ __('Permitted upstream issuers') }}</dt><dd>{{ implode(', ', $deployment['allowed_issuers']) ?: ($deployment['issuer_allowlist_required'] ? __('None') : __('No allowlist set')) }}</dd></div>
                <div><dt class="text-muted-foreground">{{ __('Secret references') }}</dt><dd>{{ implode(', ', $deployment['secret_references']) ?: __('None') }}</dd></div>
                <div><dt class="text-muted-foreground">{{ __('Automatic linking') }}</dt><dd>{{ $deployment['automatic_linking'] ? __('Allowed per rule') : __('Off') }} · {{ __('Locked') }}</dd></div>
                <div><dt class="text-muted-foreground">{{ __('Website recovery by email code') }}</dt><dd>{{ $deployment['website_recovery'] ? __('Enabled') : __('Disabled') }}</dd></div>
                <div><dt class="text-muted-foreground">{{ __('Code-only sign-in') }}</dt><dd>{{ $deployment['code_only'] ? __('Enabled') : __('Disabled') }}</dd></div>
            </dl>
        </section>
        <script type="application/json" id="federation-data">{!! \Illuminate\Support\Js::encode(compact('deployment', 'provider_types', 'redirect_uri_template', 'providers', 'rules')) !!}</script>
        <div id="admin-federation-mount">
            <noscript>{{ __('Enable JavaScript to review identity providers and sign-in rules.') }}</noscript>
        </div>
    </main>
@endsection

@push('scripts')
    @vite(['resources/js/admin-federation.tsx'])
@endpush
