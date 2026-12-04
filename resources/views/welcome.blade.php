@extends('layouts.app')

@section('title', config('app.name'))

@section('content')
    <main class="mx-auto flex min-h-screen max-w-md flex-col justify-center px-6 py-10">
        <h1 class="text-2xl font-semibold tracking-tight">{{ config('app.name') }}</h1>
        @guest
            <p class="text-muted-foreground mt-2 text-sm">
                Sign in to continue to the application that sent you here.
            </p>
            <x-ui.button :href="route('auth-manager.login')" class="mt-6 w-fit">Sign in</x-ui.button>
        @endguest
        @auth
            <p class="text-muted-foreground mt-2 text-sm">
                You are signed in as <span class="text-foreground font-medium">{{ auth()->user()->email }}</span>.
            </p>
            @if (auth()->user()->canLogin())
                <x-mail-delivery-alert class="mt-6" />
                @if (request()->boolean('access_denied'))
                    <p role="status" class="border-border text-muted-foreground mt-6 rounded-xl border px-4 py-3 text-sm">
                        That application is not available to this account. Choose another application, or try again after your access is updated.
                    </p>
                @endif
                <x-app-launcher :applications="$applications ?? []" />
            @endif
            <div class="mt-8 flex flex-wrap gap-3">
                @if (auth()->user()->canLogin())
                    <x-ui.button :href="route('auth-manager.settings.account')">Account and security</x-ui.button>
                    @if(config('delegated-access.enabled') && config('application-registry.launch_enabled'))
                        <x-ui.button :href="route('auth-manager.applications.manage')" variant="outline">Application access</x-ui.button>
                    @endif
                @endif
                @if (auth()->user()->canLogin() && auth()->user()->hasRole('admin'))
                    <x-ui.button :href="route('auth-manager.admin.users')" variant="outline">Directory administration</x-ui.button>
                    <x-ui.button :href="route('auth-manager.admin.applications')" variant="outline">Application registry</x-ui.button>
                    <x-ui.button :href="route('auth-manager.admin.identity-lifecycle')" variant="outline">Identity lifecycle</x-ui.button>
                @endif
            </div>
        @endauth
    </main>
@endsection
