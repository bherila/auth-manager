@extends('layouts.shell')
@section('title', 'API tokens')
@section('page')
<main class="mx-auto max-w-xl space-y-5 px-4 py-12">
    <h1 class="ui-page-title">API tokens</h1>
    <p>A token lets a script or connector call one API as you, with the scopes you choose. Revoke it as soon as you no longer need it.</p>
    <p class="text-sm">Agents that connected through your browser are under <a href="{{ route('auth-manager.agents.connections') }}" class="underline">Connected agents</a>.</p>
    @if($error)
        <p role="alert">{{ $error }}</p>
    @endif
    @if($secret)
        <section class="space-y-3 rounded-xl border border-border bg-card p-5" aria-labelledby="new-token">
            <h2 id="new-token" class="font-semibold">Copy your new token now</h2>
            <p>It isn’t shown again. Store it like a password.</p>
            <code class="block break-all text-sm" data-token>{{ $secret }}</code>
        </section>
    @endif

    @forelse($tokens as $token)
        <form method="POST" action="{{ route('auth-manager.api-tokens.destroy', $token->id) }}" class="space-y-2 rounded-xl border border-border bg-card p-5">
            @csrf
            <h2 class="font-semibold"><bdi>{{ $token->name }}</bdi></h2>
            <p class="break-all text-sm">{{ $names[$token->api] ?? $token->api }} · {{ implode(', ', $token->scopes) }}</p>
            <p class="text-sm text-muted-foreground">Expires {{ $token->expires_at->toFormattedDateString() }} ·
                {{ $token->last_used_at ? 'Last used '.$token->last_used_at->diffForHumans() : 'Not used yet' }}</p>
            <x-ui.button type="submit" variant="outline">Revoke</x-ui.button>
        </form>
    @empty
        <p>No API tokens.</p>
    @endforelse

    @foreach($stronger as $api)
        <p>
            @if($api['obstacle'] === 'no_passkey')
                To create a token for {{ $api['name'] }}, first <a class="underline" href="{{ route('auth-manager.settings.passkeys') }}">add a passkey</a> and sign in with it.
            @elseif($api['obstacle'] !== null)
                {{ $api['name'] }} needs a stronger sign-in than your account can use, so you can’t create a token for it.
            @else
                To create a token for {{ $api['name'] }}, <a class="underline" href="{{ route('auth-manager.api-tokens.index', ['acr_values' => $api['acr'], 'max_age' => \BWH\AuthManager\Support\FreshSignIn::seconds()]) }}">sign in with {{ $api['acr'] === \BWH\Auth\OAuth\AuthenticationRequirement::ACR_MFA ? 'two steps or a passkey' : 'your passkey' }}</a>.
            @endif
        </p>
    @endforeach

    @if($apis === [] && $stronger !== [])
    @elseif($apis === [])
        <p>No API you can use offers personal tokens.</p>
    @elseif(! $recent)
        <p>To create a token, <a class="underline" href="{{ route('auth-manager.api-tokens.index', ['max_age' => \BWH\AuthManager\Support\FreshSignIn::seconds()]) }}">sign in again</a>.</p>
    @elseif(count($tokens) >= $limit)
        <p>You have {{ $limit }} tokens. Revoke one to create another.</p>
    @else
        <form method="POST" action="{{ route('auth-manager.api-tokens.store') }}" class="space-y-4 rounded-xl border border-border bg-card p-5">
            @csrf
            <h2 class="font-semibold">Create a token</h2>
            <div class="space-y-2">
                <x-ui.label for="token-name">Name</x-ui.label>
                <x-ui.input id="token-name" name="name" maxlength="100" required />
            </div>
            @foreach($apis as $key => $api)
                <fieldset class="space-y-2">
                    <legend class="font-medium"><label><input type="radio" name="api" value="{{ $key }}" required @checked(count($apis) === 1)> {{ $api['name'] }}</label></legend>
                    <p class="break-all text-sm text-muted-foreground">{{ $api['resource'] }}</p>
                    @foreach($api['scopes'] as $scope => $definition)
                        <x-ui.label><input type="checkbox" name="choices[{{ $key }}][scopes][]" value="{{ $scope }}" @checked(in_array($scope, $api['requires'], true))> <code>{{ $scope }}</code> {{ $definition['description'] }}{{ ($definition['sensitive'] ?? false) ? ' (sensitive)' : '' }}{{ in_array($scope, $api['requires'], true) ? ' (required)' : '' }}</x-ui.label>
                    @endforeach
                    <x-ui.label for="lifetime-{{ $key }}">Lifetime</x-ui.label>
                    <select id="lifetime-{{ $key }}" name="choices[{{ $key }}][lifetime]" class="rounded-md border border-input bg-transparent px-3 py-1">
                        @foreach($api['lifetimes'] as $lifetime => $seconds)
                            <option value="{{ $lifetime }}">{{ \Carbon\CarbonInterval::seconds($seconds)->cascade()->forHumans() }}</option>
                        @endforeach
                    </select>
                </fieldset>
            @endforeach
            <x-ui.button type="submit">Create token</x-ui.button>
        </form>
    @endif
</main>
@endsection
