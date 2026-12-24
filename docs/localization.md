# Languages and accessibility

The provider's pages and email come in English, Spanish, French, Simplified Chinese and Traditional
Chinese. A language picker is under every page of someone who is not signed in, and on
**Account and security**.

## Which language a page is in

The first of these that names a language we have:

1. The one the visitor picked, in the `locale` cookie.
2. The one an application asked for in the OpenID Connect `ui_locales` parameter of this sign-in.
3. The browser's own languages, in its order.
4. The installation's, `APP_LOCALE`.

A regional code finds its language: `es-MX` is Spanish. Chinese goes by script, and by region where no
script is named: `zh-TW`, `zh-HK` and `zh-MO` are Traditional, and any other `zh` is Simplified.

## Which language an email is in

The recipient's own, kept on their account when they use the picker while signed in, or when they first
sign in on a browser with a choice. Without one, an email a person asks for is in the language of the page
they asked on; an email an administrator causes, and every alert to an operator, is in the installation's.

At sign-in the browser's choice stays and the account's fills in where the browser has none, so a shared
computer keeps its language and nobody's email changes because of it.

## The cookie

`locale` holds the value of `<html lang>` (`es`, `zh-Hans`), in plain text, for a year, for the whole
site. Other sites of the same family can read and write it:

- It is on the theme cookie's domain, for the hosts that share the theme
  (`AUTH_MANAGER_THEME_COOKIE_DOMAIN`, `AUTH_MANAGER_THEME_ALLOWED_HOSTS`).
  `AUTH_MANAGER_LANGUAGE_COOKIE_DOMAIN` names another domain. Elsewhere it belongs to one host.
- [Mounted in a host application](embedded-mode.md), the provider reads the host's cookie, and the
  account follows it at each sign-in. A translation in the host's own `lang` files wins over ours.

## What stays in English

- What programs read: OAuth `error_description`, JSON from the machine APIs, and the short answers of the
  sign-in code and passkey endpoints, which `resources/js/auth/login-errors.ts` turns into sentences.
- Console commands, logs, and reasons stored in the audit log. The audit log's page translates the
  names of events.
- The passkey list, the invitation tree and the sign-in code email, until their shared packages
  (`bwh-auth`, `bherila/auth-laravel`) are translated.

## Adding or changing a sentence

The English sentence is the key, and `resources/lang/<locale>.json` has its translation. One file serves
Blade, PHP and React.

| Where | Write |
| --- | --- |
| Blade and PHP | `__('Sign in to :application', ['application' => $name])` |
| With a count | `trans_choice(':count day\|:count days', $days)` |
| With a link or a name in bold | `RichText::of('Use the :link.', ['link' => RichText::link($url, __('sign-in page'))])` |
| React | `t('…', { name })`, `tn(count, ':count day\|:count days')`, and `tx('…', { link: <a …/> })` for elements |
| Kept in a constant | English with an `@i18n` comment in PHP, or `msg('…')` in TypeScript, and translated where it is shown |

- Write whole sentences. Do not join parts: word order differs.
- Do not put a variable inside the key. Use a `:placeholder`.
- Dates, numbers and lists go through `isoFormat`, `Locales::dateTime()`, or `formatDate`,
  `formatNumber` and `formatList` from `resources/js/lib/i18n.ts`.
- Lay out with `ms-`, `pe-`, `start-` and `text-end`, not left and right.

`node scripts/i18n.mjs` lists what each language lacks or no longer needs. The front-end tests run the
same check, compare placeholders and plural forms, and fail on text in a page that skips translation.
Laravel's own messages are in `resources/lang/<locale>/*.php`; a field a form can refuse needs its name
under `attributes` in `validation.php`. The files are under `resources` because deployments upload that
directory, and not a `lang` directory beside it.

Spanish addresses the reader as *tú*, French as *vous*, and Chinese as 你. A passkey is *llave de acceso*,
*clé d’accès*, 通行密钥 and 密碼金鑰. Chinese has one plural form.

## Adding a language

1. Add it to `Locales::NAMES`, in its own name, and to `LOCALES` in `scripts/i18n.mjs`.
2. Add `resources/lang/<locale>.json`, `resources/lang/<locale>/*.php` and
   `resources/js/messages/<locale>.js`.
3. Run the front-end tests and `php artisan test --filter=LanguageTest`.

## Accessibility

Pages aim for WCAG 2.2 AA. When you change one:

- A list of things to open is a list of buttons, with `aria-current` on the open one. Opening one moves
  the keyboard to its heading, and going back returns it to the item (`resources/js/lib/focus.ts`).
- A listbox is only for selecting several rows (`useListSelection`) or for a combobox's results.
- A toggle has `aria-pressed`; an icon alone has a label; an error has `role="alert"`.
- Colored text uses `text-ui-title`, which has 4.5:1 contrast in every accent. `text-primary` does not.
- Buttons wrap, since a translation can be half as long again. Check a phone's width in French.
