@extends('layouts.app')
@section('title', __('Invitation'))
@section('content')
    <main class="mx-auto flex flex-1 w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8">
            <h1 class="text-2xl font-semibold tracking-tight">{{ __("This invitation link doesn't work") }}</h1>
            <p class="text-muted-foreground mt-2 text-sm">{{ __('It may have expired, been replaced by a newer link, been revoked, or already been used. Ask the person who invited you to send it again.') }}</p>
            <a class="mt-4 inline-block text-sm underline" href="{{ route('auth-manager.home') }}">{{ __('Go to your account') }}</a>
        </div>
    </main>
@endsection
