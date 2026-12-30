@extends('layouts.shell')
@section('title', __('Manage sign-in access'))
@section('page')
<main class="mx-auto w-full max-w-2xl space-y-5 px-6 py-10">
    <a class="underline" href="{{ route('auth-manager.applications.manage') }}">{{ __('Application access') }}</a>
    <h1 class="ui-page-title">{{ __('Access to :application', ['application' => $application->name]) }}</h1>
    @isset($plan)
        <section class="space-y-4 rounded border p-5">
            <h2 class="text-lg font-semibold">{{ $remove ? __('Remove sign-in grant?') : __('Add sign-in grant?') }}</h2>
            <p class="wrap-anywhere font-medium"><bdi>{{ $plan['label'] }}</bdi></p>
            <p>{{ $plan['impact'] }}</p>
            <form method="post" action="{{ route('auth-manager.applications.access.sign-in.apply', $application->key) }}" class="flex flex-wrap items-center gap-4">
                @csrf
                <input type="hidden" name="confirmation" value="{{ $token }}">
                <button class="rounded border px-4 py-2 font-semibold">{{ $remove ? __('Remove grant') : __('Give access') }}</button>
                <a class="underline" href="{{ route('auth-manager.applications.access.sign-in', $application->key) }}">{{ __('Cancel') }}</a>
            </form>
        </section>
    @elseif($signInAgain)
        <x-sign-in-again-bar :href="$signInAgain['href']" :upstream="$signInAgain['upstream']" :title="__('Sign in again to change access to :application', ['application' => $application->name])" />
    @else
        @if(session('sign_in_saved'))
            <p role="status" class="wrap-anywhere rounded border p-3">{{ __('Saved.') }} {{ session('sign_in_saved') }}</p>
        @endif
        @if($errors->any())<p role="alert" class="rounded border p-3">{{ $errors->first() }}</p>@endif
        <p>{{ __('Manage sign-in for this application only. Removing a grant leaves other grants and group memberships in place.') }}</p>
        @php($preview = route('auth-manager.applications.access.sign-in.preview', $application->key))
        <section class="space-y-4 rounded border p-4">
            <h2 class="text-lg font-semibold">{{ __('People with direct access') }}</h2>
            <form method="post" action="{{ $preview }}" class="flex flex-col gap-3 sm:flex-row sm:items-end">
                @csrf
                <label class="min-w-0 sm:flex-1">{{ __('Existing account email') }}
                    <input name="email" type="email" maxlength="254" required autocomplete="off" class="mt-1 block w-full rounded border bg-transparent px-3 py-2">
                </label>
                <button class="rounded border px-3 py-2">{{ __('Review access') }}</button>
            </form>
            <ul class="divide-y">
                @forelse($direct as $entry)
                    @include('applications.sign-in-grant', ['id'=>$entry->id, 'label'=>$emails[$entry->subject]])
                @empty
                    <li>{{ __('No direct grants to manage.') }}</li>
                @endforelse
            </ul>
            <div class="flex gap-4">
                @if($direct->previousPageUrl())<a href="{{ $direct->previousPageUrl() }}" class="underline">{{ __('Previous') }}</a>@endif
                @if($direct->nextPageUrl())<a href="{{ $direct->nextPageUrl() }}" class="underline">{{ __('Next') }}</a>@endif
            </div>
        </section>
        @if($available->isNotEmpty() || $granted->isNotEmpty())
            <section class="space-y-4 rounded border p-4">
                <h2 class="text-lg font-semibold">{{ __('Groups') }}</h2>
                @if($available->isNotEmpty())
                    <form method="post" action="{{ $preview }}" class="flex flex-col gap-3 sm:flex-row sm:items-end">
                        @csrf
                        <label class="min-w-0 sm:flex-1">{{ __('Add group') }}
                            <select name="group_id" required class="mt-1 block w-full rounded border bg-transparent px-3 py-2">
                                @foreach($available as $group)<option value="{{ $group->id }}">{{ $group->name }}</option>@endforeach
                            </select>
                        </label>
                        <button class="rounded border px-3 py-2">{{ __('Review access') }}</button>
                    </form>
                @endif
                <ul class="divide-y">
                    @foreach($granted as $id=>$label)
                        @include('applications.sign-in-grant')
                    @endforeach
                </ul>
            </section>
        @endif
    @endisset
</main>
@endsection
