@extends('layouts.shell')
@section('title', __('Management connection'))
@section('page')
<main class="mx-auto max-w-2xl space-y-6 px-4 py-10">
    @isset($preview)
        <h1 class="ui-page-title">{{ __('Review a proposed change') }}</h1>
        <p>{{ __('Check the operation, destination and affected accounts. Sending or resending an invitation emails the recipient. Removing a grant revokes existing tokens.') }}</p>
        <pre class="rounded-md border p-4 text-sm whitespace-pre-wrap break-all">{{ json_encode($preview['change'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) }}</pre>
        <p>{{ __('Expires :time UTC. A new client secret appears only once after approval.', ['time' => \Carbon\CarbonImmutable::createFromTimestampUTC($preview['expires_at'])->locale(app()->getLocale())->isoFormat('ll LTS')]) }}</p>
        <form method="post" action="{{ route('auth-manager.management.apply', ['id' => $preview['preview_id']]) }}">
            @csrf
            <a class="me-4 underline" href="{{ route('auth-manager.settings.account') }}">{{ __('Cancel') }}</a>
            <button class="rounded-md bg-primary px-4 py-2 text-primary-foreground" type="submit" name="confirm" value="{{ $preview['preview_id'] }}">{{ __('Apply this change') }}</button>
        </form>
    @else
        <h1 class="ui-page-title">{{ __('Connect a management agent') }}</h1>
        <p>{{ __('Allow one connection to propose changes for ten minutes. You review and approve each change here. Connecting again cancels the previous connection and its proposals.') }}</p>
        @if ($errors->any())<p role="alert">{{ $errors->first() }}</p>@endif
        <form method="post" action="{{ route('auth-manager.management.connect') }}" class="space-y-4">
            @csrf
            @if ($admin)
                <label class="block"><input type="radio" name="scope" value="configuration" required> {{ __('Federation, sign-in clients and direct grants') }}</label>
            @endif
            <label class="block"><input type="radio" name="scope" value="invitations" required> {{ __('Invitations for one application') }}</label>
            <label class="block">{{ __('Application key for invitations') }} <input class="rounded border p-2" name="application" maxlength="64"></label>
            <label class="block"><input type="checkbox" name="consent" value="1" required> {{ __('Show a private connection token. I will share it only with my chosen client.') }}</label>
            <button class="rounded-md bg-primary px-4 py-2 text-primary-foreground" type="submit">{{ __('Connect') }}</button>
        </form>
        <form method="post" action="{{ route('auth-manager.management.revoke') }}">@csrf<button type="submit" class="underline">{{ __('Disconnect') }}</button></form>
    @endisset
</main>
@endsection
