@extends('layouts.app')

@section('title', 'Bounced mail')

@push('head')
    <meta name="robots" content="noindex, nofollow, noarchive" />
@endpush

@section('content')
    {{-- Bounce reasons are the mail service's plain text, sanitized when stored: always escaped. --}}
    <main class="mx-auto max-w-4xl space-y-6 px-6 py-10">
        <a href="{{ route('auth-manager.admin.users') }}" class="text-sm underline">Directory administration</a>
        <div>
            <h1 class="text-2xl font-semibold">Bounced mail</h1>
            <p class="text-muted-foreground mt-2 text-sm">Email this provider sent that the mail service reported as not delivered. Each entry clears itself once it is dealt with: an account when its address changes, the person confirms it, or a later email to it arrives; an invitation when it is sent again, revoked or accepted, or {{ $invitationDays }} days after the bounce.</p>
        </div>

        <section class="border-border bg-card space-y-4 rounded-xl border p-5" aria-labelledby="bounced-accounts">
            <h2 id="bounced-accounts" class="text-lg font-semibold">Accounts whose address bounced</h2>
            @forelse ($accounts as $account)
                <div class="border-border space-y-1 rounded border p-3 text-sm" data-test="bounced-account">
                    <p><span class="font-medium">{{ $account->name }}</span> <span class="text-muted-foreground break-all">{{ $account->email }}</span></p>
                    <p>A confirmation or password reset email hard-bounced on {{ $account->email_bounced_at->toDayDateTimeString() }} UTC: the address does not accept mail.</p>
                    <a class="underline" href="{{ route('auth-manager.admin.users', ['subject' => $account->providerSubject()]) }}">Check and correct the address</a>
                </div>
            @empty
                <p class="text-muted-foreground text-sm">No account has a bounced address.</p>
            @endforelse
        </section>

        <section class="border-border bg-card space-y-4 rounded-xl border p-5" aria-labelledby="bounced-invitations">
            <h2 id="bounced-invitations" class="text-lg font-semibold">Invitations whose email bounced</h2>
            <p class="text-muted-foreground text-sm">Invitations are listed by application, inviter and number. The invited address, and sending again or revoking, are on the application's access page, for the people who manage access there.</p>
            @forelse ($invitations as $invitation)
                @php($mail = $invitation->latestMail)
                <div class="border-border space-y-1 rounded border p-3 text-sm" data-test="bounced-invitation">
                    <p><span class="font-medium">{{ $applicationNames[$invitation->application] ?? $invitation->application }}</span>: invitation {{ $invitation->id }}, sent by {{ $invitation->inviter?->name ?? 'a former manager' }}</p>
                    <p>
                        {{ $mail->bounce_type === \BWH\AuthManager\Models\OutboundMailMessage::BOUNCE_HARD ? 'Hard bounce' : 'Soft bounce' }} on {{ $mail->state_changed_at->toDayDateTimeString() }} UTC.
                        @if ($mail->bounce_reason !== null)
                            The mail service said: <span dir="auto">{{ $mail->bounce_reason }}</span>
                        @endif
                    </p>
                    <a class="underline" href="{{ route('auth-manager.applications.access', $invitation->application) }}">Open the application's access page</a>
                </div>
            @empty
                <p class="text-muted-foreground text-sm">No invitation email bounced in the last {{ $invitationDays }} days.</p>
            @endforelse
        </section>
    </main>
@endsection
