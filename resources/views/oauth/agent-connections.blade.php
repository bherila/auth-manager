@extends('layouts.shell')
@use('BWH\AuthManager\Support\RichText')
@section('title', __('Connected agents'))
@section('page')
<main class="mx-auto max-w-xl space-y-5 px-4 py-12">
    <h1 class="ui-page-title">{{ __('Connected agents') }}</h1>
    <p>{{ __('Disconnecting stops renewal at once. A token already issued may keep working until it expires, within 15 minutes.') }}</p>
    @if($personalTokens)
        <p class="text-sm">{{ RichText::of('Tokens you created for scripts are under :api_tokens.', ['api_tokens' => RichText::link(route('auth-manager.api-tokens.index'), __('API tokens'))]) }}</p>
    @endif
    @forelse($connections as $client => $apis)
        <section class="space-y-3 rounded-xl border border-border bg-card p-5">
            <h2 class="font-semibold"><bdi>{{ $client }}</bdi></h2>
            @foreach($apis as $connection)
                <form method="POST" action="{{ route('auth-manager.agents.disconnect', $connection['id']) }}" class="space-y-2 border-t border-border pt-3 first:border-t-0 first:pt-0">
                    @csrf
                    <h3 class="font-medium">{{ $connection['api'] }}</h3>
                    <ul class="list-disc ps-5 text-sm">
                        @foreach($connection['scopes'] as $scope)
                            <li>{{ $scope }}</li>
                        @endforeach
                    </ul>
                    <p class="text-sm text-muted-foreground">
                        {{ __('Connected :date', ['date' => $connection['since']->isoFormat('ll')]) }}
                        · {{ $connection['used'] ? __('Last used :time', ['time' => $connection['used']->diffForHumans()]) : __('Not used yet') }}
                    </p>
                    <x-ui.button type="submit" variant="outline">{{ __('Disconnect') }}</x-ui.button>
                </form>
            @endforeach
        </section>
    @empty
        @if($older->isEmpty())
            <p>{{ __('No agents connected.') }}</p>
        @endif
    @endforelse
    @foreach($older as $connection)
        <form method="POST" action="{{ route('auth-manager.agents.disconnect', $connection->id) }}" class="space-y-3 rounded-xl border border-border bg-card p-5">
            @csrf
            <h2 class="font-semibold"><bdi>{{ $connection->name }}</bdi></h2>
            <p class="break-all text-sm">{{ $connection->resource }}</p>
            <x-ui.button type="submit" variant="outline">{{ __('Disconnect') }}</x-ui.button>
        </form>
    @endforeach
    @foreach($unused as $registration)
        <form method="POST" action="{{ route('auth-manager.agents.forget', $registration->id) }}" class="flex flex-wrap items-center gap-3">
            @csrf
            <span>{{ __('Inactive') }} · <bdi>{{ $registration->name }}</bdi></span>
            <x-ui.button type="submit" variant="outline">{{ __('Forget registration') }}</x-ui.button>
        </form>
    @endforeach
</main>
@endsection
