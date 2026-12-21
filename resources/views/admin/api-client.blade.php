@extends('layouts.shell')

@section('title', 'API client')

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('page')
    {{-- Everything a client said about itself is escaped, isolated and cut short. --}}
    @php($registrations = $client['bound'] + $client['unbound'])
    <main class="mx-auto max-w-4xl space-y-6 px-6 py-10">
        <div>
            <a class="text-sm underline" href="{{ route('auth-manager.admin.api-clients') }}">All API clients</a>
            <h1 class="mt-2 text-2xl font-semibold break-words"><bdi>{{ Str::limit($client['name'], 100) }}</bdi></h1>
            @if ($client['other_names'] > 0)
                <p class="text-muted-foreground mt-2 text-sm">Also registered under {{ $client['other_names'] }} other {{ Str::plural('name', $client['other_names']) }}.</p>
            @endif
        </div>
        @unless ($recent)
            <x-sign-in-again-bar :href="$signInAgain" :upstream="$upstream" action="revoke this client" />
        @endunless
        @if ($errors->any())
            <p role="alert" class="text-destructive text-sm">{{ $errors->first() }}</p>
        @endif

        <section class="border-border bg-card space-y-3 rounded-xl border p-5 text-sm" aria-labelledby="client-description">
            <h2 id="client-description" class="text-lg font-semibold">How it describes itself</h2>
            <dl class="space-y-2">
                <div><dt class="font-medium">Fingerprint</dt><dd><code class="break-all select-all">{{ $client['fingerprint'] }}</code>{{ $client['denied'] ? ' (denied: it cannot register again)' : '' }}</dd></div>
                @if ($client['software_id'] !== null)
                    <div><dt class="font-medium">Software ID</dt><dd class="break-all"><bdi>{{ Str::limit($client['software_id'], 100) }}</bdi></dd></div>
                @endif
                <div><dt class="font-medium">Sends people back to</dt>
                    @foreach ($client['redirects'] as $redirect)
                        <dd class="break-all"><bdi>{{ Str::limit($redirect, 200) }}</bdi></dd>
                    @endforeach
                </div>
            </dl>
        </section>

        <section class="border-border bg-card space-y-3 rounded-xl border p-5 text-sm" aria-labelledby="client-people">
            <h2 id="client-people" class="text-lg font-semibold">People</h2>
            <ul class="space-y-2">
                @forelse ($people as $person)
                    <li class="border-border rounded border p-3">
                        <a class="underline" href="{{ route('auth-manager.admin.users.api-access', $person->id) }}"><bdi>{{ $person->name }}</bdi></a>
                        <span class="text-muted-foreground break-all">{{ $person->email }}</span>
                        · {{ $person->registrations }} {{ Str::plural('registration', (int) $person->registrations) }}
                    </li>
                @empty
                    <li class="text-muted-foreground">No registration with this fingerprint is bound to a person.</li>
                @endforelse
            </ul>
            {{ $people->links() }}
        </section>

        <form method="POST" action="{{ route('auth-manager.admin.api-clients.revoke', $client['fingerprint']) }}" class="border-border bg-card space-y-3 rounded-xl border p-5 text-sm">
            @csrf
            <h2 class="text-lg font-semibold">Revoke everything</h2>
            <p>This deletes the {{ $registrations }} {{ Str::plural('registration', $registrations) }} with this fingerprint and disconnects everyone who uses one, from every API. People with a live connection now: {{ $client['people'] }}. It cannot be undone, but each person can connect again.</p>
            <p>A token already issued may keep working until it expires. To stop the client from registering again, add its fingerprint to <code>AUTH_MANAGER_API_DENIED_CLIENTS</code> first.</p>
            <x-ui.label><input type="checkbox" name="confirm" value="1" required @disabled(! $recent)> Revoke it for everyone</x-ui.label>
            <x-ui.button type="submit" variant="destructive" :disabled="! $recent">Revoke everything</x-ui.button>
        </form>
    </main>
@endsection
