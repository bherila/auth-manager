@extends('layouts.shell')

@section('title', __('Applications'))

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
    <script type="application/json" id="applications-admin-data">@json($registry)</script>
@endpush

@section('page')
    @if (session('status'))
        <div class="mx-auto max-w-7xl px-4 pt-6"><p role="status" class="border-border rounded border p-3 text-sm">{{ session('status') }}</p></div>
    @endif
    @if ($errors->any())
        <div class="mx-auto max-w-7xl px-4 pt-6" role="alert">
            <div class="border-destructive rounded border p-3 text-sm">
                <p class="font-medium">{{ __('The registration was not saved.') }}</p>
                <ul>@foreach ($errors->all() as $error)<li>{{ $error }}</li>@endforeach</ul>
            </div>
        </div>
    @endif
    {{-- The forms below are the page without its script; the React page replaces them. --}}
    <div id="applications-admin-mount">
        <main class="mx-auto max-w-4xl space-y-6 px-6 py-10">
            <div>
                <h1 class="ui-page-title">{{ __('Applications') }}</h1>
                <p class="text-muted-foreground mt-2 text-sm">{{ __('Register trusted applications for this identity provider. Registration does not create OAuth clients, grant sign-in, or change application permissions.') }}</p>
                <p class="text-muted-foreground mt-2 text-sm">{{ __('Launch destinations always use the enabled registrations below.') }} {{ $launchEnabled ? __('The identity response uses registry application keys and names.') : __('The identity response uses legacy static-client keys and names.') }}</p>
            </div>
            @include('admin.application-form', ['application' => null])
            @foreach ($applications as $application)
                @include('admin.application-form', ['application' => $application])
            @endforeach
        </main>
    </div>
@endsection

@push('scripts')
    @vite(['resources/js/admin-applications.tsx'])
@endpush
