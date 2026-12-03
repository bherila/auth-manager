@extends('layouts.app')
@section('title', 'Use an invite code')
@section('content')
<main class="mx-auto max-w-xl space-y-5 px-6 py-10">
    <h1 class="text-2xl font-semibold">Use an invite code</h1>
    @if($result = session('invite_code_result'))
        <div role="status" class="space-y-2 rounded border p-3" data-test="invite-code-result">
            <p>{{ ($result['redeemed'] ?? false) ? 'Code redeemed. Open '.$result['application'].' to see what it gives you.' : ($result['already'] ? 'You can already sign in to '.$result['application'].'.' : 'You can now sign in to '.$result['application'].'.') }}</p>
            @if($result['launch_url'])<a class="underline" href="{{ $result['launch_url'] }}">Open {{ $result['application'] }}</a>@endif
        </div>
    @elseif($sent = session('invite_code_sent'))
        <p role="status" class="rounded border p-3" data-test="invite-code-sent">
            We emailed an invitation to {{ $sent['application'] }} to <strong>{{ $sent['email'] }}</strong>. Open the link in it to finish; it proves the address is yours.
        </p>
    @endif
    @if($errors->any())
        <ul role="alert" class="list-disc rounded border p-3 pl-8">
            @foreach($errors->all() as $error)<li>{{ $error }}</li>@endforeach
        </ul>
    @endif
    <form method="post" action="{{ route('auth-manager.invite-codes.redeem') }}" class="space-y-4">
        @csrf
        <label class="block">Code <input type="text" name="code" required maxlength="64" autocomplete="off" autocapitalize="characters" spellcheck="false" value="{{ old('code', $code) }}" class="rounded border bg-background p-2"></label>
        @if($signedIn)
            <p class="text-sm">You're signed in: the code applies to this account.</p>
            <button class="rounded border px-4 py-2">Use code</button>
        @else
            <label class="block">Your email <input type="email" name="email" required maxlength="255" autocomplete="email" value="{{ old('email') }}" class="rounded border bg-background p-2"></label>
            <p class="text-sm">We'll email you a link. If you already have an account, you can also <a class="underline" href="{{ route('auth-manager.login') }}">sign in</a> first.</p>
            <button class="rounded border px-4 py-2">Email me an invitation</button>
        @endif
    </form>
</main>
@endsection
