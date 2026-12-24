@extends('layouts.app')
@section('title', __('Application access'))
@section('content')
<main class="mx-auto w-full max-w-2xl space-y-5 px-6 py-10">
    <h1 class="text-2xl font-semibold">{{ __('Application access') }}</h1>
    <p role="alert">{{ $message }}</p>
    <a class="underline" href="{{ route('auth-manager.applications.access', $application) }}">{{ __('Reload current access') }}</a>
    <a class="ms-4 underline" href="{{ route('auth-manager.home') }}">{{ __('Back to your account') }}</a>
</main>
@endsection
