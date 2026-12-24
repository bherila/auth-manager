@extends('layouts.app')
@use('BWH\AuthManager\Support\RichText')
@section('title', __('Connect an agent'))
@section('content')
<main class="mx-auto w-full max-w-lg px-4 py-12">
    <div class="space-y-5 rounded-xl border border-border bg-card p-6 text-card-foreground">
        <h1 class="text-xl font-semibold">{{ RichText::of('Connect :client to :api?', ['client' => RichText::isolate($client), 'api' => $api['name']]) }}</h1>
        <p>{{ RichText::of('Signed in as :email', ['email' => RichText::isolate(auth()->user()->email)]) }}</p>
        @if($application)
            <p class="text-sm text-muted-foreground">{{ RichText::of(':api belongs to :application.', ['api' => $api['name'], 'application' => RichText::isolate($application)]) }}</p>
        @endif
        <div class="space-y-2">
            <h2 class="font-semibold">{{ __('This client will be able to') }}</h2>
            <ul class="list-disc space-y-1 ps-5" data-scopes>
                @foreach($scopes as $scope)
                    <li data-scope="{{ $scope['name'] }}">
                        {{ $scope['description'] }}
                        @if($scope['sensitive'] ?? false)
                            <strong class="ms-1 text-sm" data-sensitive>{{ __('Sensitive') }}</strong>
                        @endif
                        @if($scope['connection'] ?? false)
                            <span class="ms-1 text-sm text-muted-foreground" data-connection>{{ __('Required to connect.') }}</span>
                        @endif
                    </li>
                @endforeach
            </ul>
            @if($withheld)
                <p class="text-sm" data-withheld>{{ RichText::of('The client asked for more. :application does not allow your account the rest, so it is not included.', ['application' => RichText::isolate($application)]) }}</p>
            @endif
        </div>
        <p class="break-all text-sm text-muted-foreground">{{ $resource }}</p>
        <p>{{ __('This client registered itself automatically and chose its own name. Allow access only if you recognize where it sends you back:') }}
            <strong class="break-all"><bdi>{{ $redirectHost }}</bdi></strong></p>
        <code class="block break-all text-sm"><bdi>{{ $redirect }}</bdi></code>
        <p>{{ RichText::of('Access renews automatically until you disconnect it. Manage it from :connected_agents.', ['connected_agents' => RichText::link(route('auth-manager.agents.connections'), __('Connected agents'))]) }}</p>
        <form method="POST" action="{{ route('auth-manager.agents.decide') }}" class="flex flex-wrap gap-3">
            @csrf
            <input type="hidden" name="nonce" value="{{ $nonce }}">
            <x-ui.button type="submit" variant="outline" name="decision" value="deny">{{ __('Cancel') }}</x-ui.button>
            <x-ui.button type="submit" name="decision" value="approve">{{ __('Allow access') }}</x-ui.button>
        </form>
    </div>
</main>
@endsection
