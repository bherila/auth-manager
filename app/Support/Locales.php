<?php

namespace BWH\AuthManager\Support;

use BWH\Ui\Localization;
use Carbon\CarbonInterface;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cookie;
use Symfony\Component\HttpFoundation\Cookie as BrowserCookie;

/**
 * The languages this provider's pages and email come in, and which one a visitor gets
 * (docs/localization.md): the one they chose, else the one the application that sent them asked
 * for (OpenID Connect's `ui_locales`), else the browser's, else the installation's own.
 */
final class Locales
{
    /** Each language in its own name, by locale. `en` is the source: it has no translation file. */
    public const NAMES = [
        'en' => 'English',
        'es' => 'Español',
        'fr' => 'Français',
        'zh_Hans' => '简体中文',
        'zh_Hant' => '繁體中文',
    ];

    /**
     * The choice, in this browser. Plain rather than encrypted, and for the whole site: a host this
     * provider is mounted in reads and writes the same one, so there is one language for both.
     */
    public const COOKIE = 'locale';

    /** Session: the language the authorization request asked for. */
    public const REQUESTED = 'auth_manager_ui_locale';

    private const RIGHT_TO_LEFT = ['ar', 'fa', 'he', 'ur'];

    /** The supported locale for a language tag (`es-MX`, `zh_TW`, `zh-Hant-HK`), or null. */
    public static function match(mixed $tag): ?string
    {
        if (! is_string($tag) || preg_match('/\A[a-z]{2,3}(?:[-_][a-z0-9]{1,8})*\z/iD', $tag) !== 1) {
            return null;
        }

        return Localization::match($tag, array_keys(self::NAMES));
    }

    /** The first supported language in a space-separated list of tags, as `ui_locales` is. */
    public static function firstOf(mixed $tags): ?string
    {
        foreach (is_string($tags) ? explode(' ', substr($tags, 0, 255)) : [] as $tag) {
            if (($locale = self::match($tag)) !== null) {
                return $locale;
            }
        }

        return null;
    }

    public static function for(Request $request): string
    {
        $chosen = self::match($request->cookie(self::COOKIE))
            ?? ($request->hasSession() ? self::match($request->session()->get(self::REQUESTED)) : null);
        if ($chosen !== null) {
            return $chosen;
        }
        foreach ($request->getLanguages() as $language) {
            if (($locale = self::match($language)) !== null) {
                return $locale;
            }
        }

        return self::installation();
    }

    /** The installation's own language: not `app.locale`, which follows the page being shown. */
    public static function installation(): string
    {
        return self::match(config('auth-manager.language.default')) ?? 'en';
    }

    /**
     * Keep a choice in this browser for a year, whoever signs in or out of it, for every site that
     * shares the cookie's domain. They write the value as `lang` does and may set it from a script.
     */
    public static function remember(string $locale): void
    {
        $host = request()->getHost();
        $domain = config('auth-manager.language.cookie_domain');
        $within = static fn (string $parent): bool => $host === $parent || str_ends_with($host, '.'.$parent);
        $shared = is_string($domain) && $within(ltrim($domain, '.'))
            // On the theme cookie's domain, for the same hosts as that cookie (layouts/theme-init).
            && ($domain !== config('auth-manager.theme.cookie_domain')
                || collect((array) config('auth-manager.theme.allowed_hosts'))->contains($within));
        // Not made by the cookie jar, which would put a host-only one on the session's domain.
        Cookie::queue(new BrowserCookie(self::COOKIE, self::tag($locale), now()->addYear(), '/', $shared ? $domain : null,
            request()->isSecure(), httpOnly: false, raw: false, sameSite: BrowserCookie::SAMESITE_LAX));
    }

    /** A moment in the page's or email's language, in UTC and said so: "Thu, Dec 24, 2026 7:26 PM UTC". */
    public static function dateTime(CarbonInterface $at): string
    {
        return $at->toImmutable()->utc()->locale(app()->getLocale())->isoFormat('llll').' UTC';
    }

    /** The BCP 47 tag for `lang` attributes and `Intl`: `zh_Hans` is `zh-Hans`. */
    public static function tag(?string $locale = null): string
    {
        return str_replace('_', '-', $locale ?? app()->getLocale());
    }

    public static function direction(?string $locale = null): string
    {
        return in_array(explode('-', self::tag($locale))[0], self::RIGHT_TO_LEFT, true) ? 'rtl' : 'ltr';
    }
}
