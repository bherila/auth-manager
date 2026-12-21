@extends('layouts.shell')

@section('title', 'API access')

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('page')
    {{-- Client and token names are other people's text: always escaped, isolated and cut short. --}}
    <main class="mx-auto max-w-4xl space-y-6 px-6 py-10">
        <div>
            <a class="text-sm underline" href="{{ route('auth-manager.admin.users', ['subject' => $person->providerSubject()]) }}">Open this person in People</a>
            <h1 class="mt-2 text-2xl font-semibold break-words">API access: <bdi>{{ $person->name }}</bdi></h1>
            <p class="text-muted-foreground mt-2 text-sm"><span class="break-all">{{ $person->email }}</span></p>
            <p class="text-muted-foreground mt-2 text-sm">Revoking a connection stops its renewal at once. A token it already holds may keep working until it expires.</p>
        </div>
        @if (session('status'))
            <p role="status" class="border-border bg-card rounded border p-3 text-sm">{{ session('status') }}</p>
        @endif
        @if (! $enabled)
            <p role="status" class="border-border bg-card rounded border p-3 text-sm">Agent connections and personal tokens are switched off here. These resume if they are switched on again, unless you revoke them.</p>
        @endif
        @unless ($recent)
            <x-sign-in-again-bar :href="$signInAgain" :upstream="$upstream" action="revoke API access" />
        @endunless
        @if ($errors->any())
            <p role="alert" class="text-destructive text-sm">{{ $errors->first() }}</p>
        @endif

        <section class="border-border bg-card space-y-3 rounded-xl border p-5 text-sm" aria-labelledby="connections">
            <h2 id="connections" class="text-lg font-semibold">Connections</h2>
            @forelse ($connections as $connection)
                <form method="POST" action="{{ route('auth-manager.admin.users.api-access.connection', [$person, $connection['id']]) }}" class="border-border space-y-1 rounded border p-3" data-test="connection">
                    @csrf
                    <h3 class="font-medium break-words"><bdi>{{ Str::limit($connection['client'], 100) }}</bdi> · {{ $apiNames[$connection['api']] ?? $connection['api'] }}</h3>
                    <p class="break-all">{{ implode(', ', $connection['scopes']) }}</p>
                    <p class="text-muted-foreground">Connected {{ $connection['since']->toFormattedDateString() }} · {{ $connection['used'] ? 'last used '.$connection['used']->diffForHumans() : 'no use recorded' }}</p>
                    @if ($connection['fingerprint'] !== null)
                        <p><a class="underline" href="{{ route('auth-manager.admin.api-clients.show', $connection['fingerprint']) }}">See this client</a></p>
                    @endif
                    <x-ui.button type="submit" variant="outline" size="sm" :disabled="! $recent">Revoke</x-ui.button>
                </form>
            @empty
                <p class="text-muted-foreground">No connections.</p>
            @endforelse
            @if ($connections->count() >= \BWH\AuthManager\Services\ApiAuthorization\ApiClients::LISTED)
                <p class="text-muted-foreground">Only the newest {{ $connections->count() }} are listed.</p>
            @endif
        </section>

        <section class="border-border bg-card space-y-3 rounded-xl border p-5 text-sm" aria-labelledby="tokens">
            <h2 id="tokens" class="text-lg font-semibold">Personal tokens</h2>
            @forelse ($tokens as $token)
                <form method="POST" action="{{ route('auth-manager.admin.users.api-access.token', [$person, $token->id]) }}" class="border-border space-y-1 rounded border p-3" data-test="personal-token">
                    @csrf
                    <h3 class="font-medium break-words"><bdi>{{ Str::limit($token->name, 100) }}</bdi> · {{ $apiNames[$token->api] ?? $token->api }}</h3>
                    <p class="break-all">{{ implode(', ', $token->scopes) }}</p>
                    <p class="text-muted-foreground">Created {{ $token->created_at->toFormattedDateString() }} · expires {{ $token->expires_at->toFormattedDateString() }} · {{ $token->last_used_at ? 'last used '.$token->last_used_at->diffForHumans() : 'not used yet' }}</p>
                    <x-ui.button type="submit" variant="outline" size="sm" :disabled="! $recent">Revoke</x-ui.button>
                </form>
            @empty
                <p class="text-muted-foreground">No personal tokens.</p>
            @endforelse
        </section>

        @if ($connections->isNotEmpty() || $tokens->isNotEmpty())
            <form method="POST" action="{{ route('auth-manager.admin.users.api-access.revoke', $person) }}" class="border-border bg-card space-y-3 rounded-xl border p-5 text-sm">
                @csrf
                <h2 class="text-lg font-semibold">Revoke everything</h2>
                <p>This ends every connection and personal token this person has. They keep their account and their access to applications, and can connect again.</p>
                <x-ui.label><input type="checkbox" name="confirm" value="1" required @disabled(! $recent)> Revoke all of this person’s API access</x-ui.label>
                <x-ui.button type="submit" variant="destructive" :disabled="! $recent">Revoke everything</x-ui.button>
            </form>
        @endif
    </main>
@endsection
