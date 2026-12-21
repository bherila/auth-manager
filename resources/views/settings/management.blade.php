@extends('layouts.shell')
@section('title', 'Management connection')
@section('page')
<main class="mx-auto max-w-2xl space-y-6 px-4 py-10">
    @isset($preview)
        <h1 class="text-2xl font-semibold">Review a proposed change</h1>
        <p>Check the operation, destination and affected accounts. Sending or resending an invitation emails the recipient. Removing a grant revokes existing tokens.</p>
        <pre class="rounded-md border p-4 text-sm whitespace-pre-wrap break-all">{{ json_encode($preview['change'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) }}</pre>
        <p>Expires {{ gmdate('Y-m-d H:i:s', $preview['expires_at']) }} UTC. A new client secret appears only once after approval.</p>
        <form method="post" action="{{ route('auth-manager.management.apply', ['id' => $preview['preview_id']]) }}">
            @csrf
            <a class="mr-4 underline" href="{{ route('auth-manager.settings.account') }}">Cancel</a>
            <button class="rounded-md bg-primary px-4 py-2 text-primary-foreground" type="submit" name="confirm" value="{{ $preview['preview_id'] }}">Apply this change</button>
        </form>
    @else
        <h1 class="text-2xl font-semibold">Connect a management agent</h1>
        <p>Allow one connection to propose changes for ten minutes. You review and approve each change here. Connecting again cancels the previous connection and its proposals.</p>
        @if ($errors->any())<p role="alert">{{ $errors->first() }}</p>@endif
        <form method="post" action="{{ route('auth-manager.management.connect') }}" class="space-y-4">
            @csrf
            @if ($admin)
                <label class="block"><input type="radio" name="scope" value="configuration" required> Federation, sign-in clients and direct grants</label>
            @endif
            <label class="block"><input type="radio" name="scope" value="invitations" required> Invitations for one application</label>
            <label class="block">Application key for invitations <input class="rounded border p-2" name="application" maxlength="64"></label>
            <label class="block"><input type="checkbox" name="consent" value="1" required> Show a private connection token. I will share it only with my chosen client.</label>
            <button class="rounded-md bg-primary px-4 py-2 text-primary-foreground" type="submit">Connect</button>
        </form>
        <form method="post" action="{{ route('auth-manager.management.revoke') }}">@csrf<button type="submit" class="underline">Disconnect</button></form>
    @endisset
</main>
@endsection
