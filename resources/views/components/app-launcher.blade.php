@props(['applications' => []])
@php
    // Literal class names so the stylesheet build keeps them. A tile without an icon (or whose
    // icon fails to load) gets a generic glyph on a tint chosen from its stable key.
    $tints = [
        'bg-sky-100 text-sky-700 dark:bg-sky-950 dark:text-sky-300',
        'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300',
        'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300',
        'bg-rose-100 text-rose-700 dark:bg-rose-950 dark:text-rose-300',
        'bg-violet-100 text-violet-700 dark:bg-violet-950 dark:text-violet-300',
        'bg-teal-100 text-teal-700 dark:bg-teal-950 dark:text-teal-300',
    ];
@endphp
<section aria-labelledby="app-launcher-heading" class="mt-8">
    <h2 id="app-launcher-heading" class="text-muted-foreground text-xs font-medium tracking-wide uppercase">{{ __('Your applications') }}</h2>
    @if ($applications === [])
        <p class="border-border text-muted-foreground mt-3 rounded-xl border border-dashed px-4 py-6 text-center text-sm">
            {{ __('No applications have been shared with you yet. When someone gives you access, it appears here.') }}
        </p>
    @else
        <ul class="mt-3 grid grid-cols-3 gap-2 sm:grid-cols-4" role="list">
            @foreach ($applications as $application)
                <li>
                    <a href="{{ $application['url'] }}" data-launcher-app="{{ $application['key'] }}"
                        class="hover:bg-accent focus-visible:ring-ring group flex flex-col items-center gap-2 rounded-xl px-2 py-3 text-center no-underline outline-none focus-visible:ring-2">
                        <span class="relative flex size-14 shrink-0 items-center justify-center overflow-hidden rounded-2xl shadow-sm ring-1 ring-black/5 dark:ring-white/10 {{ $tints[crc32($application['key']) % count($tints)] }}">
                            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" class="size-7" aria-hidden="true">
                                <rect x="2" y="4" width="20" height="16" rx="2" />
                                <path d="M10 4v4" /><path d="M2 8h20" /><path d="M6 4v4" />
                            </svg>
                            @if (! empty($application['icon']))
                                <img src="{{ $application['icon'] }}" alt="" width="56" height="56" loading="lazy" decoding="async"
                                    referrerpolicy="no-referrer" data-launcher-icon
                                    class="bg-card absolute inset-0 size-full object-cover" />
                            @endif
                        </span>
                        <span class="text-foreground line-clamp-2 text-sm leading-tight font-medium break-words">{{ $application['name'] }}</span>
                    </a>
                </li>
            @endforeach
        </ul>
    @endif
</section>
