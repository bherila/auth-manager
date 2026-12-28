{{-- Access groups an invited person joins when they accept, for a provider administrator to choose:
     $groups holds every group's name by id, $chosen the ids chosen now. --}}
<fieldset class="space-y-2">
    <legend>{{ __('Access groups (optional)') }}</legend>
    <p class="text-sm">{{ __('They join these groups when they accept, and get what each group gives, in other applications too.') }}</p>
    <div class="max-h-48 space-y-1 overflow-y-auto rounded border p-2">
        @foreach($groups as $id => $name)
            <label class="flex items-start gap-2"><input type="checkbox" name="groups[]" value="{{ $id }}" class="mt-1" @checked(in_array($id, $chosen, true))> {{ $name }}</label>
        @endforeach
    </div>
</fieldset>
