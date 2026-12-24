@extends('layouts.app')
@use('BWH\AuthManager\Support\RichText')
@section('title', __('No access'))
@section('content')
<main class="mx-auto w-full max-w-lg px-4 py-12">
    <div class="space-y-5 rounded-xl border border-border bg-card p-6 text-card-foreground">
        <h1 class="text-xl font-semibold">{{ RichText::of(':client can’t be connected', ['client' => RichText::isolate($client)]) }}</h1>
        <p>{{ RichText::of('Signed in as :email', ['email' => RichText::isolate(auth()->user()->email)]) }}</p>
        <p>{{ $explanation }}</p>
        @if($connections ?? false)
            <p><a href="{{ route('auth-manager.agents.connections') }}" class="underline">{{ __('Connected agents') }}</a></p>
        @endif
        <form method="POST" action="{{ route('auth-manager.agents.decide') }}">
            @csrf
            <input type="hidden" name="nonce" value="{{ $nonce }}">
            <x-ui.button type="submit" name="decision" value="deny">{{ RichText::of('Return to :client', ['client' => RichText::isolate($client)]) }}</x-ui.button>
        </form>
    </div>
</main>
@endsection
