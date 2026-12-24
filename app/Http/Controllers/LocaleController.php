<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\Locales;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;

/** The language picker: kept in this browser and, for someone signed in, on their account for its email. */
final class LocaleController extends Controller
{
    public function __invoke(Request $request): RedirectResponse
    {
        $locale = $request->validate(['locale' => ['required', 'string', Rule::in(array_keys(Locales::NAMES))]])['locale'];
        Locales::remember($locale);
        $user = $request->user();
        if ($user instanceof User) {
            $user->rememberLocale($locale);
        }

        return back(fallback: route('auth-manager.home'));
    }
}
