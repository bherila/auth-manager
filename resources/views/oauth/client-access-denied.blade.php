@extends('layouts.app')

@section('title', __('Application access unavailable'))

@section('content')
    <main class="mx-auto flex flex-1 w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8">
            <h1 class="text-2xl font-semibold tracking-tight">{{ __('Access to :application is unavailable', ['application' => $clientName]) }}</h1>
            <p class="text-muted-foreground mt-2 text-sm">
                {{ __('Your account is not currently allowed to sign in to this application. Contact an identity administrator if you need access.') }}
            </p>
        </div>
    </main>
@endsection
