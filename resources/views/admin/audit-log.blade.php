@extends('layouts.shell')

@section('title', 'Audit log')

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('page')
    <div id="audit-log-mount" data-max-days="{{ \BWH\AuthManager\Http\Controllers\AuditLogController::MAX_DAYS }}" data-export-rows="{{ \BWH\AuthManager\Http\Controllers\AuditLogController::EXPORT_ROWS }}">
        <main class="mx-auto max-w-7xl px-4 py-8">
            <h1 class="text-2xl font-bold tracking-tight">Audit log</h1>
            <div class="bg-card border-border mt-6 h-64 animate-pulse rounded-xl border" aria-hidden="true"></div>
        </main>
    </div>
@endsection

@push('scripts')
    @vite(['resources/js/audit-log.tsx'])
@endpush
