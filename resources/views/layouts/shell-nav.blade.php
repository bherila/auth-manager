<nav aria-label="Provider" class="space-y-4 text-sm {{ $class }}">
    @if (($back ?? null) !== null)
        {{-- Only a registered application's launch URL (App\Support\ReturnApplication). --}}
        <a href="{{ $back['url'] }}" data-nav="back"
            class="hover:bg-accent text-foreground border-border flex items-center gap-2 rounded-md border px-2 py-1.5 font-medium no-underline">
            <x-nav-icon name="back" />
            <span class="truncate">Back to {{ $back['name'] }}</span>
        </a>
    @endif
    @foreach ($sections as $section)
        <div>
            <p class="text-muted-foreground px-2 pb-1 text-xs font-medium tracking-wide uppercase">{{ $section['label'] }}</p>
            <ul class="space-y-0.5" role="list">
                @foreach ($section['items'] as $item)
                    <li>
                        <a href="{{ $item['href'] }}" data-nav="{{ $item['id'] }}"{!! $item['active'] ? ' aria-current="page"' : '' !!}
                            class="hover:bg-accent text-muted-foreground hover:text-foreground aria-[current=page]:bg-accent aria-[current=page]:text-foreground flex items-center gap-2 rounded-md px-2 py-1.5 font-medium no-underline">
                            <x-nav-icon :name="$item['icon']" />
                            <span>{{ $item['label'] }}</span>
                        </a>
                    </li>
                @endforeach
            </ul>
        </div>
    @endforeach
</nav>
