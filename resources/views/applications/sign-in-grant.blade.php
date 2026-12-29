<li class="flex items-center justify-between gap-3 py-2">
    <bdi class="min-w-0 break-words">{{ $label }}</bdi>
    <form method="post" action="{{ $preview }}">
        @csrf
        <input type="hidden" name="entry_id" value="{{ $id }}">
        <button class="underline">{{ __('Remove') }}<span class="sr-only"> {{ $label }}</span></button>
    </form>
</li>
