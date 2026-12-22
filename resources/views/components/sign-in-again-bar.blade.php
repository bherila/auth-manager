@props(['href', 'action', 'upstream' => null, 'detail' => null])
{{-- The server-rendered twin of resources/js/components/sign-in-again.tsx (docs/account-security.md#signing-in-again). Its page has no fixed header, so it sticks to the very top. --}}
<section aria-labelledby="sign-in-again-title" data-test="sign-in-again-bar"
    class="sticky top-0 z-10 flex flex-wrap items-center gap-x-4 gap-y-3 rounded-xl border border-sky-200 bg-sky-50 px-4 py-3 text-sky-900 shadow-sm dark:border-sky-900 dark:bg-sky-950 dark:text-sky-100">
    <span aria-hidden="true" class="bg-background flex size-9 flex-none items-center justify-center rounded-full">
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="size-4"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
    </span>
    <div class="min-w-0 flex-1 basis-80 space-y-0.5">
        <h2 id="sign-in-again-title" class="text-sm font-bold">{{ $upstream ? "Sign in again with {$upstream} to {$action}" : "Sign in again to {$action}" }}</h2>
        <p class="text-sm opacity-80">{{ $detail ?? 'It needs a recent sign-in. You will come straight back here.' }}</p>
    </div>
    <a href="{{ $href }}" class="bg-primary text-primary-foreground inline-flex h-10 items-center gap-1.5 rounded-md px-4 text-sm font-semibold no-underline">
        {{ $upstream ? "Continue with {$upstream}" : 'Sign in again' }}
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" class="size-4"><path d="m9 18 6-6-6-6"/></svg>
    </a>
</section>
