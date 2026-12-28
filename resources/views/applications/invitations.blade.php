{{-- Invitations to this application. Included by applications.access, whose $roleLabels, $workspaceLabels,
     $capabilities, $workspaces and $accountOnly it uses. --}}
@php
    $outcomeLabels = [
        'inviter_not_authorized' => __('The inviter can no longer give this access.'),
        'roles_not_offered' => __('The application no longer offers this access.'),
        'provisioning_unavailable' => __('The application did not offer to create the account.'),
        'not_authorized' => __('The application refused the inviter.'),
        'revision_conflict' => __('The account changed while access was being applied.'),
        'invalid_request' => __('The application could not apply this access.'),
    ];
@endphp
<section class="space-y-3 rounded border p-4" aria-labelledby="invitations-heading">
    <h2 id="invitations-heading" class="text-lg font-semibold">{{ __('Invitations') }}</h2>
    @if(session('invitation_notice'))<p role="status" class="rounded border p-3">{{ session('invitation_notice') }}</p>@endif
    @if($invitations['link'])
        <div class="space-y-2 rounded border p-3">
            <p role="alert">{{ __('The invitation email could not be sent. Share this link with the person yourself, privately: whoever opens it can accept the invitation.') }}</p>
            <label class="block">{{ __('Invitation link, shown only now.') }}
                <input type="text" readonly value="{{ $invitations['link'] }}" class="mt-1 w-full rounded border bg-background p-2 font-mono text-sm">
            </label>
            <p class="text-sm">{{ __('It works once, for the invited address only, and expires in :duration.', ['duration' => \BWH\AuthManager\Support\Duration::days((int) ($application->invitation_days ?? config('delegated-access.invitations.expires_after_days', 7)))]) }}</p>
        </div>
    @endif
    @if($invitations['form'])
        <form method="post" action="{{ route('auth-manager.applications.access.invitations.store', $application->key) }}" class="space-y-4">
            @csrf
            <p>{{ __('Invite someone by email. They accept by signing in with that address, or by creating an account with it, and then the application applies the access you choose, as though you made the change at that moment.') }}</p>
            <label class="block">{{ __('Email') }} <input type="email" name="email" required maxlength="255" autocomplete="off" class="rounded border bg-background p-2"></label>
            @if($accountOnly)
                @include('applications.provision-admin-choice')
            @else
                @if($capabilities['controls']['application_admin'])
                    <label class="block">{{ __('Application administrator') }}
                        <select name="application_admin" required class="rounded border bg-background p-2">
                            <option value="">{{ __('Choose') }}</option>
                            <option value="0">{{ __('No') }}</option>
                            <option value="1">{{ __('Yes') }}</option>
                        </select>
                    </label>
                @endif
                <fieldset class="space-y-2">
                    <legend>{{ $capabilities['controls']['application_admin'] ? __('Workspace access (choose at least one, unless they will be an application administrator)') : __('Workspace access (choose at least one)') }}</legend>
                    @for($row = 0; $row < 3; $row++)
                        <div class="flex flex-wrap gap-3">
                            <label>{{ __('Workspace') }}
                                <select name="workspaces[{{ $row }}][id]" class="rounded border bg-background p-2">
                                    <option value="">{{ __('No workspace') }}</option>
                                    @foreach($workspaces['workspaces'] as $workspace)
                                        <option value="{{ $workspace['id'] }}">{{ $workspace['label'] }}</option>
                                    @endforeach
                                </select>
                            </label>
                            <label>{{ __('Role') }}
                                <select name="workspaces[{{ $row }}][role]" class="rounded border bg-background p-2">
                                    <option value="">{{ __('Choose a role') }}</option>
                                    @foreach($capabilities['controls']['workspace_roles'] as $role)
                                        <option value="{{ $role['id'] }}">{{ $role['label'] }}</option>
                                    @endforeach
                                </select>
                            </label>
                        </div>
                    @endfor
                </fieldset>
            @endif
            @if($invitations['groups'])
                @include('applications.invitation-groups', ['groups' => $invitations['groups'], 'chosen' => []])
            @endif
            <button class="rounded border px-4 py-2 disabled:opacity-50" @disabled($signInAgain)>{{ __('Send invitation') }}</button>
            <p class="text-sm">{{ __('The answer is the same whether or not the address already has an account.') }}</p>
        </form>
    @elseif($invitations['unavailable'])
        <p>{{ $invitations['unavailable'] }}</p>
    @endif
    @if($invitations['list']->isEmpty())
        <p>{{ __('No invitations to this application yet.') }}</p>
    @else
        <ul class="space-y-3">
            @foreach($invitations['list'] as $invitation)
                @php($status = $invitation->status())
                <li class="space-y-1 rounded border p-3">
                    <p>{{ $invitation->inviter !== null
                        ? \BWH\AuthManager\Support\RichText::of(':email, invited by :name on :date', ['email' => \BWH\AuthManager\Support\RichText::strong($invitation->email, 'font-medium'), 'name' => $invitation->inviter->name, 'date' => $invitation->created_at->isoFormat('ll')])
                        : \BWH\AuthManager\Support\RichText::of(':email, invited by a former manager on :date', ['email' => \BWH\AuthManager\Support\RichText::strong($invitation->email, 'font-medium'), 'date' => $invitation->created_at->isoFormat('ll')]) }}</p>
                    <p class="text-sm">{{ __('Access:') }}
                        {{ collect([
                            ($invitation->access['application_admin'] ?? false) ? __('Application administrator') : null,
                            ...array_map(fn (array $m): string => ($workspaceLabels[$m['id']] ?? $m['id']).': '.($roleLabels[$m['role']] ?? $m['role']), $invitation->access['workspaces'] ?? []),
                        ])->filter()->implode('; ') ?: __('An account, without administration') }}</p>
                    @include('applications.invitation-group-outcome')
                    <p>
                        @switch($status)
                            @case('pending') {{ __('Pending until :date', ['date' => $invitation->expires_at->isoFormat('ll')]) }} @break
                            @case('expired') {{ __('Expired') }} @break
                            @case('revoked') {{ __('Revoked') }} @break
                            @default
                                @if($invitation->roles_status === 'applied')
                                    {{ __('Accepted; access applied') }}
                                @elseif($invitation->roles_status === 'not_applied')
                                    <strong>{{ __('Accepted; roles not applied') }}</strong>
                                    {{ $outcomeLabels[$invitation->roles_outcome] ?? __('The application did not apply this access.') }}
                                    {{ __('The person can sign in to the application; give them access above.') }}
                                @else
                                    <strong>{{ __('Accepted; roles not confirmed') }}</strong>
                                    {{ $invitation->roles_outcome === \BWH\AuthManager\Services\DelegatedAccess\DelegatedAccessTransport::STILL_UNKNOWN
                                        ? __('The application did not confirm the change, and its record of the change showed no outcome yet.')
                                        : __('The application did not confirm the change.') }}
                                    {{ __("Review this person's current access before changing it.") }}
                                @endif
                        @endswitch
                    </p>
                    @if(in_array($status, ['pending', 'expired'], true) && $invitation->latestMail !== null)
                        @include('applications.invitation-delivery', ['mail' => $invitation->latestMail])
                    @endif
                    @if($invitations['can_invite'] && in_array($status, ['pending', 'expired'], true))
                        <div class="flex flex-wrap gap-3">
                            <form method="post" action="{{ route('auth-manager.applications.access.invitations.resend', [$application->key, $invitation->id]) }}">
                                @csrf
                                <button class="underline disabled:opacity-50" @disabled($signInAgain)>{{ __('Send again with a new link') }}</button>
                            </form>
                            @if($status === 'pending')
                                <form method="post" action="{{ route('auth-manager.applications.access.invitations.revoke', [$application->key, $invitation->id]) }}">
                                    @csrf
                                    <button class="underline">{{ __('Revoke') }}</button>
                                </form>
                            @endif
                        </div>
                    @endif
                </li>
            @endforeach
        </ul>
    @endif
</section>
