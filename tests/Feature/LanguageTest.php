<?php

namespace Tests\Feature;

use BWH\AuthManager\Mail\EmailProofMail;
use BWH\AuthManager\Models\OutboundMailMessage;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\Mail\OutboundMail;
use BWH\AuthManager\Support\Locales;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Mail;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/** Which language a page and an email come in (docs/localization.md). */
class LanguageTest extends TestCase
{
    use RefreshDatabase;

    /** @return array<string, array{string, string, string}> */
    public static function browserLanguages(): array
    {
        return [
            'Spanish, from a region' => ['es-MX,en;q=0.5', 'es', 'Iniciar sesión'],
            'French, second choice' => ['de-DE,fr;q=0.8,en;q=0.5', 'fr', 'Se connecter'],
            'Chinese' => ['zh-CN', 'zh-Hans', '登录'],
            'Chinese in Taiwan' => ['zh-TW', 'zh-Hant', '登入'],
            'none of ours' => ['de-DE', 'en', 'Sign in'],
        ];
    }

    #[DataProvider('browserLanguages')]
    public function test_a_page_follows_the_browser(string $header, string $lang, string $text): void
    {
        $this->get('/login', ['Accept-Language' => $header])->assertOk()
            ->assertSee('<html lang="'.$lang.'" dir="ltr"', false)->assertSee($text);
    }

    public function test_a_choice_wins_over_the_browser_and_other_sites_can_read_it(): void
    {
        $response = $this->from('/login')->post('/language', ['locale' => 'zh_Hant'], ['Accept-Language' => 'fr'])->assertRedirect('/login');
        // The value of <html lang>, unencrypted, for a year (docs/localization.md, "The cookie").
        $cookie = $response->assertPlainCookie(Locales::COOKIE, 'zh-Hant')->getCookie(Locales::COOKIE, false);
        $this->assertSame(['/', false, 'lax'], [$cookie->getPath(), $cookie->isHttpOnly(), $cookie->getSameSite()]);
        $this->assertNull($cookie->getDomain());
        $this->assertGreaterThan(now()->addDays(364)->getTimestamp(), $cookie->getExpiresTime());

        foreach (['zh-Hant', 'zh_Hant'] as $value) {
            $this->withUnencryptedCookie(Locales::COOKIE, $value)->get('/login', ['Accept-Language' => 'fr'])->assertSee('<html lang="zh-Hant"', false);
        }
        $this->withUnencryptedCookie(Locales::COOKIE, '"><script>')->get('/login', ['Accept-Language' => 'fr'])->assertSee('<html lang="fr"', false);
    }

    public function test_only_a_language_we_have_can_be_chosen(): void
    {
        $this->post('/language', ['locale' => 'de'])->assertSessionHasErrors('locale')->assertCookieMissing(Locales::COOKIE);
    }

    public function test_the_cookie_is_shared_only_on_hosts_that_share_the_theme(): void
    {
        config(['auth-manager.theme.cookie_domain' => '.example.test', 'auth-manager.theme.allowed_hosts' => ['example.test'], 'auth-manager.language.cookie_domain' => '.example.test']);
        $domain = fn (string $host): ?string => $this->post("https://{$host}/language", ['locale' => 'es'])->getCookie(Locales::COOKIE, false)->getDomain();
        $this->assertSame('.example.test', $domain('id.example.test'));
        $this->assertNull($domain('id.example.org'));
        $this->assertNull($domain('notexample.test'));
        config(['auth-manager.theme.allowed_hosts' => ['other.example.test']]);
        $this->assertNull($domain('id.example.test'));
    }

    public function test_an_application_can_ask_for_a_language(): void
    {
        $this->get('/login?ui_locales=de+fr-CA', ['Accept-Language' => 'es'])->assertSee('<html lang="fr"', false);
        // Kept for the rest of the sign-in, below the person's own choice.
        $this->get('/login', ['Accept-Language' => 'es'])->assertSee('<html lang="fr"', false);
        $this->withUnencryptedCookie(Locales::COOKIE, 'es')->get('/login')->assertSee('<html lang="es"', false);
    }

    public function test_the_next_authorization_request_does_not_inherit_the_language_of_the_last(): void
    {
        $this->get('/oauth/authorize?response_type=code&client_id=example&ui_locales=fr', ['Accept-Language' => 'es']);
        $this->get('/login', ['Accept-Language' => 'es'])->assertSee('<html lang="fr"', false);

        $this->get('/oauth/authorize?response_type=code&client_id=example', ['Accept-Language' => 'es']);
        $this->get('/login', ['Accept-Language' => 'es'])->assertSee('<html lang="es"', false);
    }

    public function test_an_answer_to_a_form_is_in_the_pages_language(): void
    {
        config(['auth-manager.sign_in.password_reset' => true]);
        $this->post('/forgot-password', ['email' => 'not-an-address'], ['Accept-Language' => 'fr'])
            ->assertSessionHasErrors(['email' => 'Le champ adresse e-mail doit être une adresse e-mail valide.']);
    }

    public function test_a_choice_is_kept_for_the_accounts_email(): void
    {
        $user = User::factory()->create();
        $revision = $user->fresh()->updated_at;
        $this->travel(5)->minutes();
        $this->actingAs($user)->post('/language', ['locale' => 'es'])->assertRedirect();
        $this->assertSame('es', $user->fresh()->preferredLocale());
        $this->assertEquals($revision, $user->fresh()->updated_at);
    }

    public function test_signing_in_keeps_the_browsers_choice_and_fills_in_the_accounts(): void
    {
        $user = User::factory()->create();
        $signIn = function (?string $cookie) use ($user): TestResponse {
            app('cookie')->flushQueuedCookies();
            $this->defaultCookies = $this->unencryptedCookies = [];
            if ($cookie !== null) {
                $this->withUnencryptedCookie(Locales::COOKIE, $cookie);
            }
            Auth::logout();

            return $this->post('http://localhost/login/dev', ['email' => $user->email])->assertRedirect();
        };
        config(['app.env' => 'local']);

        $signIn(null)->assertCookieMissing(Locales::COOKIE);
        $this->assertNull($user->fresh()->preferredLocale());
        $signIn('fr');
        $this->assertSame('fr', $user->fresh()->preferredLocale());
        // Someone else's browser, or a choice made on the sign-in page: the page keeps it, the email does not change.
        $signIn('es')->assertCookieMissing(Locales::COOKIE);
        $this->assertSame('fr', $user->fresh()->preferredLocale());
        $signIn(null)->assertPlainCookie(Locales::COOKIE, 'fr');
    }

    public function test_email_is_in_the_recipients_language_not_the_administrators(): void
    {
        $administrator = User::factory()->create(['user_role' => 'admin']);
        $person = User::factory()->create();
        $person->rememberLocale('es');
        $other = User::factory()->create();
        $this->actingAs($administrator);
        app()->setLocale('fr');

        $subject = function (User $user): string {
            app(OutboundMail::class)->send(OutboundMailMessage::KIND_EMAIL_PROOF, $user->email, new EmailProofMail('https://id.example.test/confirm', 1), user: $user);

            return (string) Mail::mailer('array')->getSymfonyTransport()->messages()->last()->getOriginalMessage()->getSubject();
        };
        $this->assertStringStartsWith('Confirma tu correo', $subject($person));
        $this->assertStringStartsWith('Confirm your email', $subject($other));
        $this->assertStringStartsWith('Confirmez votre adresse', $subject($administrator));
        $this->assertSame('fr', app()->getLocale());
    }

    public function test_the_shared_librarys_email_is_translated(): void
    {
        $code = function (User $user, string $browser): array {
            $this->travel(5)->minutes();
            $this->postJson('/login/email-code', ['email' => $user->email], ['Accept-Language' => $browser])->assertOk();
            $email = Mail::mailer('array')->getSymfonyTransport()->messages()->last()->getOriginalMessage();

            return [(string) $email->getSubject(), (string) $email->getHtmlBody()];
        };
        [$subject, $body] = $code(User::factory()->create(), 'fr');
        $this->assertStringStartsWith('Vérifiez votre connexion', $subject);
        $this->assertStringContainsString('Votre code de vérification', $body);
        // The page behind the email's button.
        $this->assertSame(1, preg_match('~href="([^"]+/two-factor/confirm/[^"]+)"~', $body, $link));
        $this->get(html_entity_decode($link[1]), ['Accept-Language' => 'fr'])->assertOk()->assertSee('<html lang="fr"', false);

        $person = User::factory()->create();
        $person->rememberLocale('zh_Hant');
        [$subject, $body] = $code($person, 'fr');
        $this->assertStringStartsWith('驗證你的登入', $subject);
        $this->assertStringContainsString('你的驗證碼', $body);
    }

    /** The messages Laravel and this provider look up by name, not by sentence. */
    public function test_every_language_has_the_same_named_messages(): void
    {
        foreach (['auth', 'pagination', 'passwords', 'validation'] as $group) {
            $framework = Arr::dot(require base_path("vendor/laravel/framework/src/Illuminate/Translation/lang/en/{$group}.php"));
            $spanish = Arr::dot(require lang_path("es/{$group}.php"));
            foreach (array_keys(Locales::NAMES) as $locale) {
                if ($locale === 'en') {
                    continue;
                }
                $messages = Arr::dot(require lang_path("{$locale}/{$group}.php"));
                $this->assertSame(array_keys($spanish), array_keys($messages), "{$locale}/{$group}.php");
                foreach ($messages as $key => $message) {
                    if (str_starts_with($key, 'attributes.')) {
                        continue;
                    }
                    $this->assertArrayHasKey($key, $framework);
                    preg_match_all('/:[a-z]+/', $message, $used);
                    preg_match_all('/:[a-z]+/', $framework[$key], $known);
                    $this->assertSame([], array_diff($used[0], $known[0]), "{$locale}: {$key}");
                }
            }
        }
    }

    /** A rule without its message would be answered in English. */
    public function test_every_validation_rule_in_use_has_a_message(): void
    {
        $framework = require base_path('vendor/laravel/framework/src/Illuminate/Translation/lang/en/validation.php');
        $translated = require lang_path('es/validation.php');
        $source = implode('', array_map(file_get_contents(...), [...glob(app_path('Http/Controllers/*.php')), ...glob(app_path('Http/Requests/*.php'))]));
        foreach (array_keys(array_diff_key($framework, $translated)) as $rule) {
            $this->assertDoesNotMatchRegularExpression("/['|]{$rule}(?:[:|]|',? ?[\\]'])/", $source, "Add {$rule} to resources/lang/*/validation.php.");
        }
    }
}
