@extends('layouts.app')
@section('title', ($result['registration'] ?? false) ? 'Signed up' : 'Invitation accepted')
@section('content')
    <main class="mx-auto flex min-h-screen w-full max-w-md flex-col justify-center px-4 py-10 sm:px-6">
        <div class="bg-card text-card-foreground border-border rounded-xl border p-6 shadow-sm sm:p-8">
            <h1 class="text-2xl font-semibold tracking-tight">{{ ($result['registration'] ?? false) ? "You're signed up" : 'Invitation accepted' }}</h1>
            <p role="status" class="text-muted-foreground mt-2 text-sm">You can now sign in to {{ $result['application'] }} with this account.</p>
            @unless($result['roles_applied'])
                <p class="mt-4 text-sm">The access the invitation offered could not be set up yet. The people who manage {{ $result['application'] }} can see this and give you access.</p>
            @endunless
            @if(is_string($result['launch_url']) && str_starts_with($result['launch_url'], 'https://'))
                <x-ui.button :href="$result['launch_url']" size="lg" class="mt-6 w-full">Open {{ $result['application'] }}</x-ui.button>
            @endif
            <a class="mt-4 inline-block text-sm underline" href="{{ route('auth-manager.home') }}">Go to your account</a>
        </div>
    </main>
@endsection
