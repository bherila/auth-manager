@props(['page'])
{{-- Previous and next for a paginator, which may not know how many pages there are. --}}
@if ($page->hasPages())
    <nav aria-label="{{ __('Pages') }}" {{ $attributes->class('flex flex-wrap items-center gap-4 text-sm') }}>
        @if ($page->previousPageUrl())
            <a href="{{ $page->previousPageUrl() }}" rel="prev" class="underline">{{ __('Previous') }}</a>
        @endif
        <span class="text-muted-foreground">{{ $page instanceof \Illuminate\Contracts\Pagination\LengthAwarePaginator
            ? __('Page :page of :last', ['page' => $page->currentPage(), 'last' => $page->lastPage()])
            : __('Page :page', ['page' => $page->currentPage()]) }}</span>
        @if ($page->nextPageUrl())
            <a href="{{ $page->nextPageUrl() }}" rel="next" class="underline">{{ __('Next') }}</a>
        @endif
    </nav>
@endif
