<?php

namespace Tests\Embedded;

use BWH\AuthManager\Support\Locales;

/** The provider's languages inside a host application (docs/localization.md). */
class EmbeddedLanguageTest extends EmbeddedTestCase
{
    public function test_the_mounted_pages_have_their_own_translations_and_the_hosts_choice(): void
    {
        $this->get(self::HOST.'/auth/login', ['Accept-Language' => 'fr'])->assertOk()
            ->assertSee('<html lang="fr"', false)->assertSee('Se connecter');
        // The host's own page may have set it, from a script and so in plain text.
        $this->withUnencryptedCookie(Locales::COOKIE, 'zh-Hans')->get(self::HOST.'/auth/login', ['Accept-Language' => 'fr'])
            ->assertSee('<html lang="zh-Hans"', false)->assertSee('登录');
    }

    public function test_a_choice_made_here_reaches_the_host_in_plain_text(): void
    {
        $this->from(self::HOST.'/auth/login')->post(self::HOST.'/auth/language', ['locale' => 'es'])
            ->assertRedirect(self::HOST.'/auth/login')->assertPlainCookie(Locales::COOKIE, 'es');
        config(['auth-manager.sign_in.password_reset' => true]);
        $this->postJson(self::HOST.'/auth/forgot-password', ['email' => 'not-an-address'], ['Accept-Language' => 'es'])
            ->assertJsonValidationErrors(['email' => 'El campo correo electrónico debe ser un correo electrónico válido.']);
    }
}
