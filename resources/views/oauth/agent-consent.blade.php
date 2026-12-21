@extends('layouts.app')
@section('title', 'Connect an agent')
@section('content')
<main class="mx-auto max-w-lg px-4 py-12">
    <div class="space-y-5 rounded-xl border border-border bg-card p-6 text-card-foreground">
        <h1 class="text-xl font-semibold">Connect <bdi>{{ $client }}</bdi> to {{ $api['name'] }}?</h1>
        <p>Signed in as <bdi>{{ auth()->user()->email }}</bdi></p>
        @if($application)
            <p class="text-sm text-muted-foreground">{{ $api['name'] }} belongs to <bdi>{{ $application }}</bdi>.</p>
        @endif
        <div class="space-y-2">
            <h2 class="font-semibold">This client will be able to</h2>
            <ul class="list-disc space-y-1 pl-5" data-scopes>
                @foreach($scopes as $scope)
                    <li data-scope="{{ $scope['name'] }}">
                        {{ $scope['description'] }}
                        @if($scope['sensitive'] ?? false)
                            <strong class="ml-1 text-sm" data-sensitive>Sensitive</strong>
                        @endif
                        @if($scope['connection'] ?? false)
                            <span class="ml-1 text-sm text-muted-foreground" data-connection>Required to connect.</span>
                        @endif
                    </li>
                @endforeach
            </ul>
            @if($withheld)
                <p class="text-sm" data-withheld>The client asked for more. <bdi>{{ $application }}</bdi> does not allow your account the rest, so it is not included.</p>
            @endif
        </div>
        <p class="break-all text-sm text-muted-foreground">{{ $resource }}</p>
        <p>This client registered itself automatically and chose its own name. Allow access only if you
            recognise where it sends you back: <strong class="break-all"><bdi>{{ $redirectHost }}</bdi></strong>.</p>
        <code class="block break-all text-sm"><bdi>{{ $redirect }}</bdi></code>
        <p>Access renews automatically until you disconnect it. Manage it from
            <a href="{{ route('auth-manager.agents.connections') }}" class="underline">Connected agents</a>.</p>
        <form method="POST" action="{{ route('auth-manager.agents.decide') }}" class="flex flex-wrap gap-3">
            @csrf
            <input type="hidden" name="nonce" value="{{ $nonce }}">
            <x-ui.button type="submit" variant="outline" name="decision" value="deny">Cancel</x-ui.button>
            <x-ui.button type="submit" name="decision" value="approve">Allow access</x-ui.button>
        </form>
    </div>
</main>
@endsection
