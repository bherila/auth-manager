{{-- The access groups $invitation gives, and what became of them. Their names are for provider
     administrators ($invitations['groups']); anyone else learns only that some were chosen. --}}
@php($groupNames = $invitations['groups'])
@if($invitation->groupIds() !== [])
    <p class="text-sm" data-test="invitation-groups">
        @if($groupNames === null)
            {{ __('A provider administrator also chose access groups for this person.') }}
        @else
            {{ __('Groups:') }} {{ collect($invitation->groupIds())->map(fn (int $id): string => $groupNames[$id] ?? __('Deleted group'))->implode('; ') }}
        @endif
    </p>
    @if($groupNames !== null)
        @foreach($invitation->groups_outcome ?? [] as $group)
            @if(isset(\BWH\AuthManager\Services\Invitations\InvitationGroups::REASONS[$group['outcome']]))
                <p class="text-sm" data-test="invitation-group-not-joined">
                    <strong>{{ __('Not added to :group', ['group' => $groupNames[$group['id']] ?? __('Deleted group')]) }}</strong>
                    {{ __(\BWH\AuthManager\Services\Invitations\InvitationGroups::REASONS[$group['outcome']]) }}
                </p>
            @endif
        @endforeach
    @endif
@endif
