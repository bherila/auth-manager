<?php

namespace BWH\AuthManager\Support;

use BWH\Ui\Accent;

final class DeploymentBranding
{
    /** The theme tokens a deployment may colour, as scripts/branding/package.py emits them. */
    public const COLOR_TOKENS = [
        'background', 'foreground', 'card', 'card-foreground', 'popover', 'popover-foreground',
        'primary', 'primary-foreground', 'secondary', 'secondary-foreground', 'muted',
        'muted-foreground', 'accent', 'accent-foreground', 'destructive',
        'destructive-foreground', 'border', 'input', 'ring',
    ];

    private const NUMBER = '(?:[0-9]+(?:\\.[0-9]+)?|\\.[0-9]+)';

    public function enabled(): bool
    {
        return config('branding.enabled') === true;
    }

    /**
     * Whether the logo stands in for the application name: the deployment says its artwork is a
     * wordmark, and a valid light logo is configured. Otherwise the name stays visible as text.
     */
    public function logoIncludesName(): bool
    {
        return config('branding.logo_includes_name') === true && $this->asset('logo_light') !== null;
    }

    /** Only deployment-owned root-relative files below the mount, never browser or client input. */
    public function asset(string $key): ?string
    {
        $extensions = match ($key) {
            'logo_light', 'logo_dark' => ['svg', 'png', 'webp', 'jpg', 'jpeg'],
            'favicon' => ['ico', 'svg', 'png'],
            'stylesheet' => ['css'],
            default => [],
        };
        $path = config('branding.'.$key);
        if (! $this->enabled() || ! is_string($path)
            || ! preg_match('~\A'.preg_quote(Mount::path('/branding'), '~').'/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*\.[a-z]+\z~D', $path)
            || ! in_array(pathinfo($path, PATHINFO_EXTENSION), $extensions, true)) {
            return null;
        }

        return $path;
    }

    /**
     * The configured theme colours as CSS, or null when there are none. Each scheme keeps only
     * known tokens with a bounded raw HSL triple; anything else is left out, so the result
     * holds nothing but custom property declarations. The light colours are scoped away from
     * dark mode, so a token coloured for one scheme leaves the other scheme's default alone.
     */
    public function colorStyles(): ?string
    {
        if (! $this->enabled()) {
            return null;
        }

        $rules = [];
        foreach (['light' => ':root:not(.dark)', 'dark' => ':root.dark'] as $scheme => $selector) {
            $colors = config('branding.colors.'.$scheme);
            $declarations = [];
            foreach (self::COLOR_TOKENS as $token) {
                $value = is_array($colors) ? ($colors[$token] ?? null) : null;
                if (is_string($value) && ($color = $this->color($value)) !== null) {
                    $declarations[] = '--'.$token.': '.$color.';';
                }
            }
            if ($declarations !== []) {
                $rules[] = $selector.' { '.implode(' ', $declarations).' }';
            }
        }

        return $rules === [] ? null : implode("\n", $rules);
    }

    /**
     * The color of the top bar, sidebar and headings on signed-in pages. A branded deployment
     * that has not chosen one gets the neutral Mono, which suits any logo and theme colours.
     */
    public function accent(): Accent
    {
        if (! $this->enabled()) {
            return Accent::Amber;
        }
        $accent = config('branding.accent');

        return (is_string($accent) ? Accent::tryFrom($accent) : null) ?? Accent::Mono;
    }

    /** A raw HSL triple: hue 0-360, saturation and lightness 0-100%. */
    private function color(string $value): ?string
    {
        if (! preg_match('~\A\s*('.self::NUMBER.')\s+('.self::NUMBER.')%\s+('.self::NUMBER.')%\s*\z~D', $value, $parts)
            || (float) $parts[1] > 360 || (float) $parts[2] > 100 || (float) $parts[3] > 100) {
            return null;
        }

        return $parts[1].' '.$parts[2].'% '.$parts[3].'%';
    }

    public function emailLogo(): ?string
    {
        $path = $this->asset('logo_light');
        $base = config('app.url');
        $parts = is_string($base) ? parse_url($base) : false;
        if ($path === null || ! is_array($parts) || ($parts['scheme'] ?? '') !== 'https'
            || empty($parts['host'])
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])
            || ! in_array($parts['path'] ?? '', ['', '/'], true)) {
            return null;
        }

        return rtrim($base, '/').$path;
    }
}
