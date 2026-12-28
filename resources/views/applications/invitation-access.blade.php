{{-- The access an invitation gives, chosen from what the application offers. $chosen is what a pending
     invitation gives now, to change it, or null for a new one. Uses $capabilities, $workspaces,
     $workspaceLabels, $roleLabels and $accountOnly of applications.access. --}}
@if($accountOnly)
    @include('applications.provision-admin-choice')
@else
    @php($memberships = array_values($chosen['workspaces'] ?? []))
    @if($capabilities['controls']['application_admin'])
        <label class="block">{{ __('Application administrator') }}
            <select name="application_admin" required class="rounded border bg-background p-2">
                <option value="">{{ __('Choose') }}</option>
                <option value="0" @selected($chosen !== null && ! $chosen['application_admin'])>{{ __('No') }}</option>
                <option value="1" @selected($chosen !== null && $chosen['application_admin'])>{{ __('Yes') }}</option>
            </select>
        </label>
    @endif
    <fieldset class="space-y-2">
        <legend>{{ $capabilities['controls']['application_admin'] ? __('Workspace access (choose at least one, unless they will be an application administrator)') : __('Workspace access (choose at least one)') }}</legend>
        @for($row = 0; $row < max(3, count($memberships)); $row++)
            @php($membership = $memberships[$row] ?? ['id' => '', 'role' => ''])
            <div class="flex flex-wrap gap-3">
                <label>{{ __('Workspace') }}
                    <select name="workspaces[{{ $row }}][id]" class="rounded border bg-background p-2">
                        <option value="">{{ __('No workspace') }}</option>
                        @foreach($workspaces['workspaces'] as $workspace)
                            <option value="{{ $workspace['id'] }}" @selected($workspace['id'] === $membership['id'])>{{ $workspace['label'] }}</option>
                        @endforeach
                        {{-- Not among those listed now: kept unless it is changed. --}}
                        @if($membership['id'] !== '' && ! in_array($membership['id'], array_column($workspaces['workspaces'], 'id'), true))
                            <option value="{{ $membership['id'] }}" selected>{{ $workspaceLabels[$membership['id']] ?? $membership['id'] }}</option>
                        @endif
                    </select>
                </label>
                <label>{{ __('Role') }}
                    <select name="workspaces[{{ $row }}][role]" class="rounded border bg-background p-2">
                        <option value="">{{ __('Choose a role') }}</option>
                        @foreach($capabilities['controls']['workspace_roles'] as $role)
                            <option value="{{ $role['id'] }}" @selected($role['id'] === $membership['role'])>{{ $role['label'] }}</option>
                        @endforeach
                    </select>
                </label>
            </div>
        @endfor
    </fieldset>
@endif
