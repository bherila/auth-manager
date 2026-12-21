@extends('layouts.shell')
@section('title', 'Connected agents')
@section('page')
<main class="mx-auto max-w-xl space-y-5 px-4 py-12">
    <h1 class="text-2xl font-semibold">Connected agents</h1>
    <p>Disconnecting stops renewal at once. A token already issued may keep working until it expires, within 15 minutes.</p>
    @if($personalTokens)
        <p class="text-sm">Tokens you created for scripts are under <a href="{{ route('auth-manager.api-tokens.index') }}" class="underline">API tokens</a>.</p>
    @endif
    @forelse($connections as $client => $apis)
        <section class="space-y-3 rounded-xl border border-border bg-card p-5">
            <h2 class="font-semibold"><bdi>{{ $client }}</bdi></h2>
            @foreach($apis as $connection)
                <form method="POST" action="{{ route('auth-manager.agents.disconnect', $connection['id']) }}" class="space-y-2 border-t border-border pt-3 first:border-t-0 first:pt-0">
                    @csrf
                    <h3 class="font-medium">{{ $connection['api'] }}</h3>
                    <ul class="list-disc pl-5 text-sm">
                        @foreach($connection['scopes'] as $scope)
                            <li>{{ $scope }}</li>
                        @endforeach
                    </ul>
                    <p class="text-sm text-muted-foreground">
                        Connected {{ $connection['since']->toFormattedDateString() }}
                        · {{ $connection['used'] ? 'last used '.$connection['used']->diffForHumans() : 'not used yet' }}
                    </p>
                    <x-ui.button type="submit" variant="outline">Disconnect</x-ui.button>
                </form>
            @endforeach
        </section>
    @empty
        @if($older->isEmpty())
            <p>No agents connected.</p>
        @endif
    @endforelse
    @foreach($older as $connection)
        <form method="POST" action="{{ route('auth-manager.agents.disconnect', $connection->id) }}" class="space-y-3 rounded-xl border border-border bg-card p-5">
            @csrf
            <h2 class="font-semibold"><bdi>{{ $connection->name }}</bdi></h2>
            <p class="break-all text-sm">{{ $connection->resource }}</p>
            <x-ui.button type="submit" variant="outline">Disconnect</x-ui.button>
        </form>
    @endforeach
    @foreach($unused as $registration)
        <form method="POST" action="{{ route('auth-manager.agents.forget', $registration->id) }}" class="flex flex-wrap items-center gap-3">
            @csrf
            <span>Inactive · <bdi>{{ $registration->name }}</bdi></span>
            <x-ui.button type="submit" variant="outline">Forget registration</x-ui.button>
        </form>
    @endforeach
</main>
@endsection
