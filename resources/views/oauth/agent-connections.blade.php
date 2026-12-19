@extends('layouts.app')
@section('title', 'Connected agents')
@section('content')
<main class="mx-auto max-w-xl space-y-5 px-4 py-12">
    <h1 class="text-2xl font-semibold">Connected agents</h1>
    @if(session('limit'))
        <p role="alert">You’ve reached the limit of 25 registered clients. Forget an inactive registration to make room for another client.</p>
    @endif
    <p>Disconnecting stops renewal. Access ends when the current token expires, within 15 minutes.</p>
    @forelse($connections as $connection)
        <form method="POST" action="{{ route('auth-manager.agents.disconnect', $connection->id) }}" class="space-y-3 rounded-xl border border-border bg-card p-5">
            @csrf
            <h2 class="font-semibold"><bdi>{{ $connection->name }}</bdi></h2>
            <p class="break-all text-sm">{{ $connection->resource }}</p>
            <p class="break-all text-sm text-muted-foreground">Callback · <bdi>{{ $connection->redirect_uri }}</bdi></p>
            <x-ui.button type="submit" variant="outline">Disconnect</x-ui.button>
        </form>
    @empty
        <p>No agents connected.</p>
    @endforelse
    @foreach($unused as $registration)
        <form method="POST" action="{{ route('auth-manager.agents.forget', $registration->id) }}" class="flex flex-wrap items-center gap-3">
            @csrf
            <span>Inactive · <bdi>{{ $registration->name }}</bdi></span>
            <x-ui.button type="submit" variant="outline">Forget registration</x-ui.button>
        </form>
    @endforeach
</main>
@endsection
