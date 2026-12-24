<?php

namespace BWH\AuthManager\Support;

use Illuminate\Contracts\Support\Htmlable;
use Illuminate\Support\HtmlString;

/**
 * A translated sentence with markup inside it. The sentence and every plain value are escaped;
 * only values that are already HTML, such as link() and strong(), go in as they are. So each
 * language can put the link or the name where its own word order needs it.
 */
final class RichText
{
    /** @param array<string, Htmlable|string|int|float|null> $values placeholders without the colon */
    public static function of(string $key, array $values = []): HtmlString
    {
        $replace = [];
        foreach ($values as $name => $value) {
            $replace[':'.$name] = e($value);
        }

        return new HtmlString(strtr(e(__($key)), $replace));
    }

    public static function link(string $href, string $label, string $class = 'underline'): HtmlString
    {
        return new HtmlString('<a href="'.e($href).'" class="'.e($class).'">'.e($label).'</a>');
    }

    public static function strong(string $value, string $class = ''): HtmlString
    {
        return new HtmlString('<strong'.($class === '' ? '' : ' class="'.e($class).'"').'>'.e($value).'</strong>');
    }

    /** A setting or value written exactly as it is, in every language. */
    public static function code(string $value): HtmlString
    {
        return new HtmlString('<code>'.e($value).'</code>');
    }

    /** A name someone chose, kept from changing the direction of the sentence around it. */
    public static function isolate(string $value): HtmlString
    {
        return new HtmlString('<bdi>'.e($value).'</bdi>');
    }
}
