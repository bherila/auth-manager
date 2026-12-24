{{-- The language of these pages (docs/localization.md). Plain buttons, so it works without a script and
     nothing changes until one is pressed. Each name is in its own language, and says so to a screen reader. --}}
<nav aria-label="{{ __('Language') }}" {{ $attributes }} data-test="language-picker">
    <form method="POST" action="{{ route('auth-manager.locale') }}" class="flex flex-wrap items-center justify-center gap-x-1">
        @csrf
        @foreach (\BWH\AuthManager\Support\Locales::NAMES as $locale => $name)
            <button type="submit" name="locale" value="{{ $locale }}" lang="{{ \BWH\AuthManager\Support\Locales::tag($locale) }}"
                @if ($locale === app()->getLocale()) aria-current="true" @endif
                class="text-muted-foreground hover:text-foreground aria-[current]:text-foreground min-h-8 rounded-md px-2 text-sm hover:underline aria-[current]:font-semibold">{{ $name }}</button>
        @endforeach
    </form>
</nav>
