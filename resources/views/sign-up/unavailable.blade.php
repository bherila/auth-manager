@extends('layouts.app')
@section('title', __('Sign-up unavailable'))
@section('content')
    <main class="mx-auto flex flex-1 w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8">
            <h1 class="text-2xl font-semibold tracking-tight">{{ __('Sign-up unavailable') }}</h1>
            <p class="text-muted-foreground mt-2 text-sm">{{ __("This application doesn't take sign-ups here. If someone invited you, use the link in their email.") }}</p>
        </div>
    </main>
@endsection
