@extends('layouts.app')
@section('title', 'Temporarily unavailable')
@section('content')
<main class="mx-auto max-w-lg px-4 py-12">
    <div class="space-y-5 rounded-xl border border-border bg-card p-6 text-card-foreground">
        <h1 class="text-xl font-semibold">Temporarily unavailable</h1>
        <p><bdi>{{ $application }}</bdi> decides who may connect to it, and could not be reached just now.
            <bdi>{{ $client }}</bdi> has not been given access.</p>
        <p>Reload this page in a minute to try again.</p>
    </div>
</main>
@endsection
