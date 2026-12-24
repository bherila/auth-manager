@extends('layouts.app')
@use('BWH\AuthManager\Support\RichText')
@section('title', __('Temporarily unavailable'))
@section('content')
<main class="mx-auto w-full max-w-lg px-4 py-12">
    <div class="space-y-5 rounded-xl border border-border bg-card p-6 text-card-foreground">
        <h1 class="text-xl font-semibold">{{ __('Temporarily unavailable') }}</h1>
        <p>{{ RichText::of(':application decides who may connect to it, and could not be reached just now. :client has not been given access.', ['application' => RichText::isolate($application), 'client' => RichText::isolate($client)]) }}</p>
        <p>{{ __('Reload this page in a minute to try again.') }}</p>
    </div>
</main>
@endsection
