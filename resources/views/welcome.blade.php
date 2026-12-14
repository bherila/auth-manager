@extends('layouts.shell')

@section('title', config('app.name'))

@section('page')
    @auth
        @if (auth()->user()->canLogin())
            <main class="mx-auto max-w-3xl px-6 py-10">
                <h1 class="text-2xl font-semibold tracking-tight">Your applications</h1>
                <p class="text-muted-foreground mt-2 text-sm">
                    Signed in as <span class="text-foreground font-medium">{{ auth()->user()->email }}</span>.
                    The switcher at the top of every page opens these too.
                </p>
                <x-mail-delivery-alert class="mt-6" />
                @if (request()->boolean('access_denied'))
                    <p role="status" class="border-border text-muted-foreground mt-6 rounded-xl border px-4 py-3 text-sm">
                        That application is not available to this account. Choose another application, or try again after your access is updated.
                    </p>
                @endif
                <x-app-launcher :applications="$applications ?? []" />
            </main>
        @else
            <main class="mx-auto flex min-h-screen max-w-md flex-col justify-center px-6 py-10">
                <h1 class="text-2xl font-semibold tracking-tight">{{ config('app.name') }}</h1>
                <p class="text-muted-foreground mt-2 text-sm">
                    You are signed in as <span class="text-foreground font-medium">{{ auth()->user()->email }}</span>.
                </p>
            </main>
        @endif
    @endauth
    @guest
        <main class="mx-auto flex min-h-screen max-w-md flex-col justify-center px-6 py-10">
            <h1 class="text-2xl font-semibold tracking-tight">{{ config('app.name') }}</h1>
            <p class="text-muted-foreground mt-2 text-sm">
                Sign in to continue to the application that sent you here.
            </p>
            <x-ui.button :href="route('auth-manager.login')" class="mt-6 w-fit">Sign in</x-ui.button>
        </main>
    @endguest
@endsection
