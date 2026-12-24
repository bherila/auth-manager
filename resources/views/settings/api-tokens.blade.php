@extends('layouts.shell')
@use('BWH\AuthManager\Support\RichText')
@section('title', __('API tokens'))
@section('page')
<main class="mx-auto max-w-xl space-y-5 px-4 py-12">
    <h1 class="ui-page-title">{{ __('API tokens') }}</h1>
    <p>{{ __('A token lets a script or connector call one API as you, with the scopes you choose. Revoke it as soon as you no longer need it.') }}</p>
    <p class="text-sm">{{ RichText::of('Agents that connected through your browser are under :connected_agents.', ['connected_agents' => RichText::link(route('auth-manager.agents.connections'), __('Connected agents'))]) }}</p>
    @if($error)
        <p role="alert">{{ $error }}</p>
    @endif
    @if($secret)
        <section class="space-y-3 rounded-xl border border-border bg-card p-5" aria-labelledby="new-token">
            <h2 id="new-token" class="font-semibold">{{ __('Copy your new token now') }}</h2>
            <p>{{ __('It isn’t shown again. Store it like a password.') }}</p>
            <code class="block break-all text-sm" data-token>{{ $secret }}</code>
        </section>
    @endif

    @forelse($tokens as $token)
        <form method="POST" action="{{ route('auth-manager.api-tokens.destroy', $token->id) }}" class="space-y-2 rounded-xl border border-border bg-card p-5">
            @csrf
            <h2 class="font-semibold"><bdi>{{ $token->name }}</bdi></h2>
            <p class="break-all text-sm">{{ $names[$token->api] ?? $token->api }} · {{ implode(', ', $token->scopes) }}</p>
            <p class="text-sm text-muted-foreground">{{ __('Expires :date', ['date' => $token->expires_at->isoFormat('ll')]) }} ·
                {{ $token->last_used_at ? __('Last used :time', ['time' => $token->last_used_at->diffForHumans()]) : __('Not used yet') }}</p>
            <x-ui.button type="submit" variant="outline">{{ __('Revoke') }}</x-ui.button>
        </form>
    @empty
        <p>{{ __('No API tokens.') }}</p>
    @endforelse

    @foreach($stronger as $api)
        <p>
            @if($api['obstacle'] === 'no_passkey')
                {{ RichText::of('To create a token for :api, first :add_a_passkey and sign in with it.', ['api' => $api['name'], 'add_a_passkey' => RichText::link(route('auth-manager.settings.passkeys'), __('add a passkey'))]) }}
            @elseif($api['obstacle'] !== null)
                {{ __(':api needs a stronger sign-in than your account can use, so you can’t create a token for it.', ['api' => $api['name']]) }}
            @else
                {{ RichText::of('To create a token for :api, :sign_in.', ['api' => $api['name'], 'sign_in' => RichText::link(
                    route('auth-manager.api-tokens.index', ['acr_values' => $api['acr'], 'max_age' => \BWH\AuthManager\Support\FreshSignIn::seconds()]),
                    $api['acr'] === \BWH\Auth\OAuth\AuthenticationRequirement::ACR_MFA ? __('sign in with two steps or a passkey') : __('sign in with your passkey'),
                )]) }}
            @endif
        </p>
    @endforeach

    @if($apis === [] && $stronger !== [])
    @elseif($apis === [])
        <p>{{ __('No API you can use offers personal tokens.') }}</p>
    @elseif(! $recent)
        <p>{{ RichText::of('To create a token, :sign_in_again.', ['sign_in_again' => RichText::link(route('auth-manager.api-tokens.index', ['max_age' => \BWH\AuthManager\Support\FreshSignIn::seconds()]), __('sign in again'))]) }}</p>
    @elseif(count($tokens) >= $limit)
        <p>{{ trans_choice('You have :count token. Revoke it to create another.|You have :count tokens. Revoke one to create another.', $limit) }}</p>
    @else
        <form method="POST" action="{{ route('auth-manager.api-tokens.store') }}" class="space-y-4 rounded-xl border border-border bg-card p-5">
            @csrf
            <h2 class="font-semibold">{{ __('Create a token') }}</h2>
            <div class="space-y-2">
                <x-ui.label for="token-name">{{ __('Name') }}</x-ui.label>
                <x-ui.input id="token-name" name="name" maxlength="100" required />
            </div>
            @foreach($apis as $key => $api)
                <fieldset class="space-y-2">
                    <legend class="font-medium"><label><input type="radio" name="api" value="{{ $key }}" required @checked(count($apis) === 1)> {{ $api['name'] }}</label></legend>
                    <p class="break-all text-sm text-muted-foreground">{{ $api['resource'] }}</p>
                    @foreach($api['scopes'] as $scope => $definition)
                        <x-ui.label class="min-h-6 leading-snug"><input type="checkbox" name="choices[{{ $key }}][scopes][]" value="{{ $scope }}" @checked(in_array($scope, $api['requires'], true))> <code>{{ $scope }}</code> {{ $definition['description'] }}{{ ($definition['sensitive'] ?? false) ? ' ('.__('sensitive').')' : '' }}{{ in_array($scope, $api['requires'], true) ? ' ('.__('required').')' : '' }}</x-ui.label>
                    @endforeach
                    <x-ui.label for="lifetime-{{ $key }}">{{ __('Lifetime') }}</x-ui.label>
                    <select id="lifetime-{{ $key }}" name="choices[{{ $key }}][lifetime]" class="rounded-md border border-input bg-transparent px-3 py-1">
                        @foreach($api['lifetimes'] as $lifetime => $seconds)
                            <option value="{{ $lifetime }}">{{ \Carbon\CarbonInterval::seconds($seconds)->cascade()->forHumans() }}</option>
                        @endforeach
                    </select>
                </fieldset>
            @endforeach
            <x-ui.button type="submit">{{ __('Create token') }}</x-ui.button>
        </form>
    @endif
</main>
@endsection
