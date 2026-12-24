@extends('layouts.shell')

@section('title', __('Identity lifecycle'))

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('page')
    <main class="mx-auto max-w-4xl space-y-6 px-6 py-10">
        <div>
            <h1 class="ui-page-title">{{ __('Identity lifecycle') }}</h1>
            <p class="text-muted-foreground mt-2 text-sm">{{ __('Provider deletion and application reconciliation are separate steps. Provider purge or an expired retention window never means an application acknowledged completion.') }}</p>
            <p class="text-muted-foreground mt-2 text-sm">{{ __('Application names below are snapshots taken when deletion started. This page does not verify existing application browser sessions.') }}</p>
        </div>
        @forelse ($tombstones as $tombstone)
            <section class="border-border bg-card space-y-4 rounded-xl border p-5">
                <h2 class="text-lg font-semibold">{{ __('Subject :subject', ['subject' => $tombstone['subject']]) }}</h2>
                <dl class="grid gap-2 text-sm sm:grid-cols-2">
                    <div><dt class="font-medium">{{ __('Deletion accepted') }}</dt><dd>{{ $tombstone['tombstoned_at'] }}</dd></div>
                    <div><dt class="font-medium">{{ __('Retention deadline') }}</dt><dd>{{ $tombstone['purge_after'] }}{{ $tombstone['retention_expired'] ? ' ('.__('expired').')' : '' }}</dd></div>
                    <div><dt class="font-medium">{{ __('Provider record') }}</dt><dd>{{ $tombstone['provider_purged_at'] ? __('Purged at :time', ['time' => $tombstone['provider_purged_at']]) : __('Retained') }}</dd></div>
                    <div><dt class="font-medium">{{ __('Application reconciliation') }}</dt><dd>{{ __(':pending pending of :expected expected', ['pending' => $tombstone['pending_count'], 'expected' => count($tombstone['applications'])]) }}</dd></div>
                </dl>
                @if ($tombstone['applications'] === [])
                    <p class="text-muted-foreground text-sm">{{ __('No applications were expected in the deletion snapshot.') }}</p>
                @else
                    <ul class="space-y-2 text-sm">
                        @foreach ($tombstone['applications'] as $application)
                            <li class="border-border rounded border p-3">
                                <span class="font-medium">{{ $application['name'] }}</span>
                                <span class="text-muted-foreground break-all">({{ $application['id'] }})</span>
                                <span> — {{ $application['acknowledged_at'] ? __('Acknowledged at :time', ['time' => $application['acknowledged_at']]) : __('Pending acknowledgement') }}</span>
                            </li>
                        @endforeach
                    </ul>
                @endif
            </section>
        @empty
            <p class="text-muted-foreground">{{ __('No identity deletions have been recorded.') }}</p>
        @endforelse
        <x-pagination :page="$tombstones" />
    </main>
@endsection
