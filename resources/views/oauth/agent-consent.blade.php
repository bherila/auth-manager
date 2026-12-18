@extends('layouts.app')
@section('title', 'Connect an agent')
@section('content')
<main class="mx-auto max-w-lg px-4 py-12">
    <div class="space-y-5 rounded-xl border border-border bg-card p-6 text-card-foreground">
        <h1 class="text-xl font-semibold">Connect <bdi>{{ $client }}</bdi> to {{ $api['name'] }}?</h1>
        <p>Signed in as <bdi>{{ auth()->user()->email }}</bdi></p>
        <p>{{ $api['scopes']['mcp:use']['description'] }}</p>
        <p class="break-all text-sm text-muted-foreground">{{ $resource }}</p>
        <p>The client provided its name. Check the callback address before allowing access.</p>
        <code class="block break-all text-sm"><bdi>{{ $redirect }}</bdi></code>
        <p>Access renews automatically. Disconnect this client from
            <a href="{{ route('auth-manager.agents.connections') }}" class="underline">Connected agents</a> at any time.</p>
        <form method="POST" action="{{ route('auth-manager.agents.decide') }}" class="flex flex-wrap gap-3">
            @csrf
            <input type="hidden" name="nonce" value="{{ $nonce }}">
            <x-ui.button type="submit" variant="outline" name="decision" value="deny">Cancel</x-ui.button>
            <x-ui.button type="submit" name="decision" value="approve">Allow access</x-ui.button>
        </form>
    </div>
</main>
@endsection
