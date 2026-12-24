@extends('layouts.app')
@use('BWH\AuthManager\Support\RichText')
@section('title', __('Application access'))
@section('content')
@php
    $roleLabels = array_column($capabilities['controls']['workspace_roles'], 'label', 'id');
    $workspaceLabels = array_column($workspaces['workspaces'], 'label', 'id');
    // What the application may add: observations about accounts, and role descriptions.
    $listedMetadata = \BWH\AuthManager\Support\DelegatedMetadata::reported($subjects['subjects']);
    $describedRoles = array_values(array_filter($capabilities['controls']['workspace_roles'], fn (array $role): bool => isset($role['description'])));
@endphp
<main class="mx-auto w-full max-w-3xl space-y-6 px-6 py-10">
    <a class="underline" href="{{ route('auth-manager.home') }}">{{ __('Back to your account') }}</a>
    <h1 class="text-2xl font-semibold">{{ __('Access to :application', ['application' => $application->name]) }}</h1>
    <p>{{ $accountOnly ? __('The application decides which accounts you can manage. Provider administration does not grant application permissions.') : __('The application decides which accounts and workspaces you can manage. Provider administration does not grant application permissions.') }}</p>
    @if(session('status'))<p role="status">{{ session('status') }}</p>@endif
    @if($saved)<p role="status" class="rounded border p-3">{{ __('The application confirmed the access update.') }}</p>@endif
    @if(session('access_failure'))<p role="alert" class="rounded border p-3">{{ session('access_failure') }}</p>@endif
    @if(session('access_notice'))<p role="status" class="rounded border p-3">{{ session('access_notice') }}</p>@endif
    @if($signInAgain)
        <x-sign-in-again-bar :href="$signInAgain['href']" :upstream="$signInAgain['upstream']" :title="__('Sign in again to change access to :application', ['application' => $application->name])" />
    @endif
    @if($errors->any())
        <ul role="alert" class="list-disc rounded border p-3 ps-8">
            @foreach($errors->all() as $error)<li>{{ $error }}</li>@endforeach
        </ul>
    @endif
    <section class="space-y-3 rounded border p-4">
        <h2 class="text-lg font-semibold">{{ __('Choose an account') }}</h2>
        <form method="post" action="{{ route('auth-manager.applications.access.browse', $application->key) }}" class="flex flex-wrap items-end gap-3" role="search" aria-label="{{ __('Search accounts') }}">
            @csrf
            @if($subject !== null)<input type="hidden" name="subject" value="{{ $subject }}">@endif
            @include('applications.search-fields', ['except' => 'subject_query'])
            <label>{{ __('Search accounts') }}
                <input type="search" name="subject_query" value="{{ $searches['subject_query'] ?? '' }}" required minlength="2" maxlength="100" autocomplete="off" class="rounded border bg-background p-2">
            </label>
            <button class="rounded border px-3 py-2">{{ __('Search') }}</button>
            @isset($searches['subject_query'])
                <a class="underline" href="{{ route('auth-manager.applications.access', array_filter(['application' => $application->key, 'subject' => $subject, ...array_diff_key($searches, ['subject_query' => true])], fn ($value) => $value !== null)) }}">{{ __('Clear search') }}</a>
            @endisset
        </form>
        <p class="text-sm">{{ __('Matches names and email addresses the application holds, among the accounts it lets you see.') }}</p>
        @if($subjects['subjects'] === [])
            <p>{{ isset($searches['subject_query']) ? __('No account you can see matches this search.') : __('No accounts to show.') }}</p>
        @else
            <div class="overflow-x-auto"><table class="w-full text-start">
                <thead>
                    <tr>
                        <th scope="col" class="p-2 text-start">{{ __('Account') }}</th>
                        @foreach($listedMetadata as $label)<th scope="col" class="p-2 text-start">{{ $label }}</th>@endforeach
                        <th scope="col" class="p-2 text-start"><span class="sr-only">{{ __('Action') }}</span></th>
                    </tr>
                </thead>
                <tbody>
                    @foreach($subjects['subjects'] as $candidate)
                        <tr class="border-t" @if($candidate['subject'] === $subject) aria-current="true" @endif>
                            <td class="p-2">{{ $candidate['label'] }}</td>
                            @foreach($listedMetadata as $field => $label)
                                <td class="p-2">@include('applications.metadata-value', ['value' => $candidate[$field] ?? null])</td>
                            @endforeach
                            <td class="p-2"><a class="underline" href="{{ route('auth-manager.applications.access', ['application' => $application->key, 'subject' => $candidate['subject'], ...$searches]) }}">{{ __('Review access') }}</a></td>
                        </tr>
                    @endforeach
                </tbody>
            </table></div>
        @endif
        @if($subjects['next_cursor'])
            <form method="post" action="{{ route('auth-manager.applications.access.browse', $application->key) }}">
                @csrf
                @include('applications.search-fields')
                <input type="hidden" name="subject_cursor" value="{{ $subjects['next_cursor'] }}">
                <button class="underline">{{ __('More accounts') }}</button>
            </form>
        @endif
    </section>
    @if(!$accountOnly)
        <section class="space-y-3 rounded border p-4">
            <h2 class="text-lg font-semibold">{{ __('Find a workspace') }}</h2>
            <form method="post" action="{{ route('auth-manager.applications.access.browse', $application->key) }}" class="flex flex-wrap items-end gap-3" role="search" aria-label="{{ __('Search workspaces') }}">
                @csrf
                @if($subject !== null)<input type="hidden" name="subject" value="{{ $subject }}">@endif
                @include('applications.search-fields', ['except' => 'workspace_query'])
                <label>{{ __('Search workspaces') }}
                    <input type="search" name="workspace_query" value="{{ $searches['workspace_query'] ?? '' }}" required minlength="2" maxlength="100" autocomplete="off" class="rounded border bg-background p-2">
                </label>
                <button class="rounded border px-3 py-2">{{ __('Search') }}</button>
                @isset($searches['workspace_query'])
                    <a class="underline" href="{{ route('auth-manager.applications.access', array_filter(['application' => $application->key, 'subject' => $subject, ...array_diff_key($searches, ['workspace_query' => true])], fn ($value) => $value !== null)) }}">{{ __('Clear search') }}</a>
                @endisset
            </form>
            <p class="text-sm">{{ isset($searches['workspace_query']) ? __('Workspace choices on this page list only workspaces matching this search.') : __('Narrow the workspace choices on this page by name.') }}</p>
        </section>
    @endif
    @if($describedRoles !== [])
        <section class="space-y-3 rounded border p-4">
            <h2 class="text-lg font-semibold">{{ __('Roles in :application', ['application' => $application->name]) }}</h2>
            <dl class="space-y-2">
                @foreach($describedRoles as $role)
                    <div><dt class="font-semibold">{{ $role['label'] }}</dt><dd>{{ $role['description'] }}</dd></div>
                @endforeach
            </dl>
        </section>
    @endif
    @if($provisionByEmail)
        <section class="space-y-3 rounded border p-4">
            <h2 class="text-lg font-semibold">{{ __('Give access to someone new') }}</h2>
            <p>{{ $accountOnly
                ? __('Enter the exact email address the person signs in with. If they can sign in to :application and have no account there yet, the application creates it with the administrator setting you choose.', ['application' => $application->name])
                : __('Enter the exact email address the person signs in with. If they can sign in to :application and have no account there yet, the application creates it with the workspace and role you choose.', ['application' => $application->name]) }}</p>
            <form method="post" action="{{ route('auth-manager.applications.access.provision', $application->key) }}" class="space-y-4">
                @csrf
                @include('applications.operation-id')
                @include('applications.search-fields')
                <label class="block">{{ __('Email') }} <input type="email" name="email" required maxlength="255" autocomplete="off" class="rounded border bg-background p-2"></label>
                @if($accountOnly)
                    @include('applications.provision-admin-choice')
                @else
                <label class="block">{{ __('Workspace') }}
                    <select name="new_workspace" required class="rounded border bg-background p-2">
                        <option value="">{{ __('Select a workspace') }}</option>
                        @foreach($workspaces['workspaces'] as $workspace)
                            <option value="{{ $workspace['id'] }}">{{ $workspace['label'] }}</option>
                        @endforeach
                    </select>
                </label>
                <label class="block">{{ __('Role') }}
                    <select name="new_role" required class="rounded border bg-background p-2">
                        <option value="">{{ __('Choose a role') }}</option>
                        @foreach($capabilities['controls']['workspace_roles'] as $role)
                            <option value="{{ $role['id'] }}">{{ $role['label'] }}</option>
                        @endforeach
                    </select>
                </label>
                @endif
                <button class="rounded border px-4 py-2 disabled:opacity-50" @disabled($signInAgain)>{{ __('Give access') }}</button>
            </form>
        </section>
    @endif
    @if($invitations !== null)
        @include('applications.invitations')
    @endif
    @if($directory !== null)
        <section class="space-y-3 rounded border p-4">
            <h2 class="text-lg font-semibold">{{ __('Give access to someone new') }}</h2>
            <p>{{ __('People who can sign in to :application through this account service. Choosing one reviews their access in the application, which decides whether you may create their account.', ['application' => $application->name]) }}</p>
            <form method="post" action="{{ route('auth-manager.applications.access.browse', $application->key) }}" class="flex flex-wrap gap-3">
                @csrf
                <label>{{ __('Search people') }} <input type="search" name="directory_search" value="{{ $directorySearch }}" maxlength="100" class="rounded border bg-background p-2"></label>
                <button class="rounded border px-3 py-2">{{ __('Search') }}</button>
            </form>
            @if(count($directory['people']))
                <form method="post" action="{{ route('auth-manager.applications.access.browse', $application->key) }}" class="flex flex-wrap gap-3">
                    @csrf
                    <input type="hidden" name="directory_search" value="{{ $directorySearch }}">
                    <label>{{ __('Person') }}
                        <select name="subject" required class="rounded border bg-background p-2">
                            <option value="">{{ __('Select a person') }}</option>
                            @foreach($directory['people'] as $person)
                                <option value="{{ $person['subject'] }}" @selected($person['subject'] === $subject)>{{ $person['name'] }} ({{ $person['email'] }})</option>
                            @endforeach
                        </select>
                    </label>
                    <button class="rounded border px-3 py-2">{{ __('Review access') }}</button>
                </form>
            @else
                <p>{{ __('No one who can sign in to this application matches.') }}</p>
            @endif
            @if($directory['next_page'])
                <form method="post" action="{{ route('auth-manager.applications.access.browse', $application->key) }}">
                    @csrf
                    <input type="hidden" name="directory_search" value="{{ $directorySearch }}">
                    <input type="hidden" name="directory_page" value="{{ $directory['next_page'] }}">
                    <button class="underline">{{ __('More people') }}</button>
                </form>
            @endif
        </section>
    @endif
    @if($state)
        <section class="space-y-3 rounded border p-4">
            <h2 class="text-lg font-semibold">{{ __('Current access') }}</h2>
            <p>{{ __('Account reference: :reference', ['reference' => $subject]) }}</p>
            @php($stateMetadata = \BWH\AuthManager\Support\DelegatedMetadata::reported([$state]))
            @if($stateMetadata !== [])
                <dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
                    @foreach($stateMetadata as $field => $label)
                        <dt>{{ $label }}</dt><dd>@include('applications.metadata-value', ['value' => $state[$field]])</dd>
                    @endforeach
                </dl>
                <p class="text-sm">{{ __('As the application reports them; they do not affect access.') }}</p>
            @endif
            @if(!$state['provisioned'])
                <p>{{ __('This account has not been provisioned in the application. A sign-in grant does not create an application account.') }}</p>
                @if($state['allowed_edits']['provision'] && $writes && $directory !== null)
                    <form method="post" action="{{ route('auth-manager.applications.access.provision', $application->key) }}" class="space-y-4">
                        @csrf
                        @include('applications.operation-id')
                        @include('applications.search-fields')
                        <input type="hidden" name="subject" value="{{ $subject }}">
                        @if($accountOnly)
                            @include('applications.provision-admin-choice')
                            <button class="rounded border px-4 py-2 disabled:opacity-50" @disabled($signInAgain)>{{ __('Create account') }}</button>
                            <p class="text-sm">{{ __("The application creates this person's account, bound to their sign-in here, with the administrator setting you choose.") }}</p>
                        @else
                        <label class="block">{{ __('Workspace') }}
                            <select name="new_workspace" required class="rounded border bg-background p-2">
                                <option value="">{{ __('Select a workspace') }}</option>
                                @foreach($workspaces['workspaces'] as $workspace)
                                    <option value="{{ $workspace['id'] }}">{{ $workspace['label'] }}</option>
                                @endforeach
                            </select>
                        </label>
                        <label class="block">{{ __('Role') }}
                            <select name="new_role" required class="rounded border bg-background p-2">
                                <option value="">{{ __('Choose a role') }}</option>
                                @foreach($capabilities['controls']['workspace_roles'] as $role)
                                    <option value="{{ $role['id'] }}">{{ $role['label'] }}</option>
                                @endforeach
                            </select>
                        </label>
                        <button class="rounded border px-4 py-2 disabled:opacity-50" @disabled($signInAgain)>{{ __('Create account and give access') }}</button>
                        <p class="text-sm">{{ __("The application creates this person's account, bound to their sign-in here, with the workspace and role you choose.") }}</p>
                        @endif
                    </form>
                    @if($workspaces['next_cursor'])
                        <form method="post" action="{{ route('auth-manager.applications.access.browse', $application->key) }}">
                            @csrf
                            @include('applications.search-fields')
                            <input type="hidden" name="subject" value="{{ $subject }}">
                            <input type="hidden" name="workspace_cursor" value="{{ $workspaces['next_cursor'] }}">
                            <button class="underline">{{ __('More workspaces') }}</button>
                        </form>
                    @endif
                @endif
            @else
                <form method="post" action="{{ route('auth-manager.applications.access.update', $application->key) }}" class="space-y-4">
                    @csrf
                    @include('applications.operation-id')
                    @include('applications.search-fields')
                    <input type="hidden" name="subject" value="{{ $subject }}">
                    <input type="hidden" name="expected_revision" value="{{ $state['revision'] }}">
                    @if($state['allowed_edits']['application_admin'] && $capabilities['controls']['application_admin'])
                        <label class="block">{{ __('Application administrator') }}
                            <select name="application_admin" class="rounded border bg-background p-2">
                                <option value="0" @selected(!$state['access']['application_admin'])>{{ __('No') }}</option>
                                <option value="1" @selected($state['access']['application_admin'])>{{ __('Yes') }}</option>
                            </select>
                        </label>
                    @else
                        <p>{{ $state['access']['application_admin'] ? __('Application administrator: Yes (read-only)') : __('Application administrator: No (read-only)') }}</p>
                        <input type="hidden" name="application_admin" value="{{ $state['access']['application_admin'] ? '1' : '0' }}">
                    @endif
                    @if($accountOnly)
                        {{-- No workspaces: the administrator setting above is the whole of this account's access here. --}}
                    @else
                        <h3 class="font-semibold">{{ __('Workspace access') }}</h3>
                        @php($droppableEffects = false)
                        @forelse($state['access']['workspaces'] as $index => $membership)
                            {{-- A current role the application no longer advertises cannot be shown in a select without
                                 the browser choosing another one, so that membership is read-only here. --}}
                            @php($droppable = $state['allowed_edits']['workspaces'] && $membership['editable'] && array_key_exists($membership['role'], $roleLabels))
                            <div class="space-y-1">
                                <div class="flex items-center gap-3">
                                    <input type="hidden" name="workspaces[{{ $index }}][id]" value="{{ $membership['id'] }}">
                                    <label>{{ $workspaceLabels[$membership['id']] ?? $membership['id'] }}
                                        @if($droppable)
                                            <select name="workspaces[{{ $index }}][role]" class="rounded border bg-background p-2" @isset($membership['removal_effects']) aria-describedby="removal-effects-{{ $index }}" @endisset>
                                                @foreach($capabilities['controls']['workspace_roles'] as $role)
                                                    <option value="{{ $role['id'] }}" @selected($membership['role'] === $role['id'])>{{ $role['label'] }}</option>
                                                @endforeach
                                                <option value="">{{ __('Remove access') }}</option>
                                            </select>
                                        @else
                                            <span>{{ __(':role (not editable here)', ['role' => $roleLabels[$membership['role']] ?? $membership['role']]) }}</span>
                                            <input type="hidden" name="workspaces[{{ $index }}][role]" value="{{ $membership['role'] }}">
                                        @endif
                                    </label>
                                </div>
                                {{-- Shown with this membership alone: what removing it also removes. A role change takes nothing. --}}
                                @if($droppable && isset($membership['removal_effects']))
                                    @php($droppableEffects = true)
                                    <div class="ps-4 text-sm">
                                        <p>{{ __('Removing this membership also removes:') }}</p>
                                        @include('applications.removal-effects', ['effects' => $membership['removal_effects'], 'id' => 'removal-effects-'.$index])
                                    </div>
                                @endif
                            </div>
                        @empty
                            <p>{{ __('No workspace memberships.') }}</p>
                        @endforelse
                        @if($droppableEffects)
                            @include('applications.removal-notice')
                            <label class="flex items-start gap-2">
                                <input type="checkbox" name="confirm_effects" value="1" class="mt-1">
                                <span>{{ __('If I remove a membership above, I understand :application also removes the records listed with it.', ['application' => $application->name]) }}</span>
                            </label>
                        @endif
                        @if($state['allowed_edits']['workspaces'] && count($state['access']['workspaces']) < 100)
                            <label class="block">{{ __('Add workspace') }}
                                <select name="new_workspace" class="rounded border bg-background p-2">
                                    <option value="">{{ __('No additional workspace') }}</option>
                                    @foreach($workspaces['workspaces'] as $workspace)
                                        @if(!in_array($workspace['id'], array_column($state['access']['workspaces'], 'id'), true))
                                            <option value="{{ $workspace['id'] }}">{{ $workspace['label'] }}</option>
                                        @endif
                                    @endforeach
                                </select>
                            </label>
                            <label class="block">{{ __('New workspace role') }}
                                <select name="new_role" class="rounded border bg-background p-2">
                                    <option value="">{{ __('Choose a role') }}</option>
                                    @foreach($capabilities['controls']['workspace_roles'] as $role)
                                        <option value="{{ $role['id'] }}">{{ $role['label'] }}</option>
                                    @endforeach
                                </select>
                            </label>
                        @endif
                    @endif
                    @if(count($state['access']['workspaces']) >= 100)
                        <p>{{ __('Remove and save a workspace membership before adding another.') }}</p>
                    @endif
                    @if($writes && ($accountOnly
                        ? $state['allowed_edits']['application_admin'] && $capabilities['controls']['application_admin']
                        : $state['allowed_edits']['application_admin'] || $state['allowed_edits']['workspaces']))
                        <button class="rounded border px-4 py-2 disabled:opacity-50" @disabled($signInAgain)>{{ __('Save access') }}</button>
                    @else
                        <p>{{ __('Access changes are unavailable for this account or integration.') }}</p>
                    @endif
                </form>
                @if($workspaces['next_cursor'] && $state['allowed_edits']['workspaces'])
                    <form method="post" action="{{ route('auth-manager.applications.access.browse', $application->key) }}">
                        @csrf
                        @include('applications.search-fields')
                        <input type="hidden" name="subject" value="{{ $subject }}">
                        <input type="hidden" name="workspace_cursor" value="{{ $workspaces['next_cursor'] }}">
                        <button class="underline">{{ __('More workspaces (reloads current access)') }}</button>
                    </form>
                @endif
                @if($writes && $state['allowed_edits']['remove'])
                    @include('applications.remove-access')
                @endif
            @endif
        </section>
    @endif
</main>
@endsection
