@extends('layouts.shell')

@section('title', 'API clients')

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('page')
    {{-- A client chose its own name: always escaped, isolated and cut short. --}}
    <main class="mx-auto max-w-4xl space-y-6 px-6 py-10">
        <div>
            <h1 class="text-2xl font-semibold">API clients</h1>
            <p class="text-muted-foreground mt-2 text-sm">Clients that registered themselves to use APIs through this provider. Registrations that describe themselves the same way share a fingerprint and one entry here. A client chooses its own name, so a familiar one proves nothing about who made it.</p>
        </div>
        @if (session('status'))
            <p role="status" class="border-border bg-card rounded border p-3 text-sm">{{ session('status') }}</p>
        @endif
        @if (! $enabled)
            <p role="status" class="border-border bg-card rounded border p-3 text-sm">Agent connections are switched off here. Existing ones resume if they are switched on again, unless you revoke them.</p>
        @endif
        @if ($remaining)
            <p class="text-muted-foreground text-sm">Some older registrations are not grouped yet. Reload to group more.</p>
        @endif
        <p class="text-sm">To refuse a client’s future registrations, add its fingerprint to <code>AUTH_MANAGER_API_DENIED_CLIENTS</code> in this deployment’s configuration. Fingerprints denied now: {{ $denied }}.</p>
        @if ($ignored > 0)
            <p role="alert" class="text-destructive text-sm">Entries ignored because they are not fingerprints: {{ $ignored }}.</p>
        @endif

        @forelse ($groups as $group)
            <section class="border-border bg-card space-y-3 rounded-xl border p-5" data-test="api-client">
                <h2 class="text-lg font-semibold break-words"><bdi>{{ Str::limit($group['name'], 100) }}</bdi>
                    @if ($group['other_names'] > 0)
                        <span class="text-muted-foreground text-sm font-normal">and {{ $group['other_names'] }} other {{ Str::plural('name', $group['other_names']) }}</span>
                    @endif
                    @if ($group['denied'])
                        <span class="text-destructive text-sm font-normal">Denied</span>
                    @endif
                </h2>
                <dl class="grid gap-2 text-sm sm:grid-cols-2">
                    <div><dt class="font-medium">Registrations bound to a person</dt><dd>{{ $group['bound'] }}</dd></div>
                    <div><dt class="font-medium">People with live connections</dt><dd>{{ $group['people'] }}</dd></div>
                    <div><dt class="font-medium">Unbound, expiring within a day</dt><dd>{{ $group['unbound'] }}</dd></div>
                    <div><dt class="font-medium">Registered in the last day</dt><dd>{{ $group['recent'] }}</dd></div>
                </dl>
                <p class="text-sm">Fingerprint <code class="break-all select-all">{{ $group['fingerprint'] }}</code></p>
                <a class="text-sm underline" href="{{ route('auth-manager.admin.api-clients.show', $group['fingerprint']) }}">See its people, or revoke it</a>
            </section>
        @empty
            <p class="text-muted-foreground">No client is registered.</p>
        @endforelse
        {{ $groups->links() }}
    </main>
@endsection
