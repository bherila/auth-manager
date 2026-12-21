@extends('layouts.app')
@section('title', 'No access')
@section('content')
<main class="mx-auto max-w-lg px-4 py-12">
    <div class="space-y-5 rounded-xl border border-border bg-card p-6 text-card-foreground">
        <h1 class="text-xl font-semibold"><bdi>{{ $client }}</bdi> can’t be connected</h1>
        <p>Signed in as <bdi>{{ auth()->user()->email }}</bdi></p>
        <p>{{ $explanation }}</p>
        @if($connections ?? false)
            <p><a href="{{ route('auth-manager.agents.connections') }}" class="underline">Connected agents</a></p>
        @endif
        <form method="POST" action="{{ route('auth-manager.agents.decide') }}">
            @csrf
            <input type="hidden" name="nonce" value="{{ $nonce }}">
            <x-ui.button type="submit" name="decision" value="deny">Return to <bdi>{{ $client }}</bdi></x-ui.button>
        </form>
    </div>
</main>
@endsection
