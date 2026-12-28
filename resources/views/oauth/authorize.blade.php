@extends('layouts.app')

@section('title', __('Authorize application'))

@section('content')
    <main class="mx-auto w-full flex flex-1 max-w-lg flex-col justify-center px-4 py-10 sm:px-6">
        <div class="bg-card text-card-foreground border-border min-w-0 rounded-xl border p-6 shadow-sm sm:p-8">
            <h1 class="wrap-anywhere text-2xl font-semibold tracking-tight">{{ __('Authorize :application', ['application' => $client->name]) }}</h1>
            @if ($consentPage['selfRegistered'])
                <p class="mt-2 text-sm font-semibold" data-test="consent-unverified">{{ __('Unverified application') }}</p>
            @endif

            {{-- The short sentence is only true when identity is all that was asked for. --}}
            @if ($consentPage['identityOnly'])
                <p class="text-muted-foreground mt-2 text-sm">{{ __('This application is requesting access to your account identity.') }}</p>
            @else
                <h2 class="mt-4 text-sm font-semibold">{{ __('This application will be able to') }}</h2>
                <ul class="mt-2 list-disc space-y-1 ps-5 text-sm" data-test="consent-scopes">
                    @foreach ($consentPage['permissions'] as $permission)
                        <li class="wrap-anywhere">{{ $permission }}</li>
                    @endforeach
                </ul>
            @endif

            @if ($consentPage['returnsTo'] !== null)
                <p class="mt-4 text-sm" data-test="consent-returns-to">
                    {{ $consentPage['selfRegistered']
                        ? __('This client registered itself automatically and chose its own name. Allow access only if you recognize where it sends you back:')
                        : __('After you continue, your browser returns to:') }}
                    <strong class="block break-all"><bdi>{{ $consentPage['returnsTo'] }}</bdi></strong>
                </p>
            @endif

            <div class="mt-6 flex flex-wrap gap-3">
                <form method="POST" action="{{ route('passport.authorizations.approve') }}">
                    @csrf
                    <input type="hidden" name="state" value="{{ $request->state }}" />
                    <input type="hidden" name="client_id" value="{{ $client->getKey() }}" />
                    <input type="hidden" name="auth_token" value="{{ $authToken }}" />
                    <x-ui.button type="submit" autofocus>{{ __('Continue') }}</x-ui.button>
                </form>

                <form method="POST" action="{{ route('passport.authorizations.deny') }}">
                    @csrf
                    @method('DELETE')
                    <input type="hidden" name="state" value="{{ $request->state }}" />
                    <input type="hidden" name="client_id" value="{{ $client->getKey() }}" />
                    <input type="hidden" name="auth_token" value="{{ $authToken }}" />
                    <x-ui.button type="submit" variant="outline">{{ __('Cancel') }}</x-ui.button>
                </form>
            </div>
        </div>
    </main>
@endsection
