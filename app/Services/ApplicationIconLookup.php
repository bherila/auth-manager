<?php

namespace BWH\AuthManager\Services;

use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Support\PublicAddresses;
use DOMDocument;
use DOMElement;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\RequestException;
use Illuminate\Support\Facades\Http;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * Finds the icons an application's own site declares, and fetches one of them, for an
 * administrator choosing a launcher icon (docs/application-registry.md, "Icons").
 *
 * Every request goes only to HTTPS on port 443 of a host whose addresses are all public, pinned
 * to the address checked, with no redirects followed, short timeouts and a byte limit. The site
 * is the registration's launch URL host; icon addresses come from its own page or manifest.
 */
class ApplicationIconLookup
{
    public const MAX_CANDIDATES = 12;

    private const PAGE_BYTES = 524288;

    private const MANIFEST_BYTES = 262144;

    public const IMAGE_BYTES = 1048576;

    public function __construct(private readonly PublicAddresses $addresses) {}

    /**
     * The icons the application's site offers, best first.
     *
     * @return list<array{url: string, kind: string, sizes: ?string}>
     */
    public function candidates(RegisteredApplication $application): array
    {
        abort_unless((bool) config('application-registry.icon_lookup', true), 404);
        $origin = $this->origin((string) $application->launch_url);
        abort_if($origin === null, 422, __('The application\'s sign-in URL is not an HTTPS address this provider can look up.'));

        $found = [];
        $page = $this->fetch($origin.'/', self::PAGE_BYTES, false);
        if ($page !== null && str_contains(strtolower($page['type']), 'html')) {
            foreach ($this->links($page['body']) as $link) {
                $url = $this->resolve($link['href'], $origin.'/');
                if ($url === null) {
                    continue;
                }
                if ($link['rel'] === 'manifest') {
                    foreach ($this->manifestIcons($url) as $icon) {
                        $found[] = $icon;
                    }
                } else {
                    $found[] = ['url' => $url, 'kind' => $link['rel'], 'sizes' => $link['sizes']];
                }
            }
        }
        // The conventional address iOS asks for when a page declares none.
        $found[] = ['url' => $origin.'/apple-touch-icon.png', 'kind' => 'conventional', 'sizes' => null];

        $rank = ['apple-touch-icon' => 0, 'manifest' => 1, 'icon' => 2, 'conventional' => 3];
        usort($found, static fn (array $a, array $b): int => [$rank[$a['kind']], -self::largest($a['sizes'])] <=> [$rank[$b['kind']], -self::largest($b['sizes'])]);
        $unique = [];
        foreach ($found as $candidate) {
            $unique[$candidate['url']] ??= $candidate;
        }

        return array_slice(array_values($unique), 0, self::MAX_CANDIDATES);
    }

    /**
     * One of the site's own icons, as bytes. Only an address the site offered right now is
     * fetched, so the lookup cannot be pointed anywhere else.
     */
    public function image(RegisteredApplication $application, string $url): string
    {
        $offered = array_column($this->candidates($application), 'url');
        abort_unless(in_array($url, $offered, true), 422, __('That icon is not one the application\'s site offers.'));
        $image = $this->fetch($url, self::IMAGE_BYTES, true);
        abort_if($image === null, 422, __('The icon could not be downloaded from the application\'s site.'));

        return $image['body'];
    }

    /** @return list<array{url: string, kind: string, sizes: ?string}> */
    private function manifestIcons(string $url): array
    {
        $manifest = $this->fetch($url, self::MANIFEST_BYTES, false);
        $data = $manifest === null ? null : json_decode($manifest['body'], true);
        if (! is_array($data) || ! isset($data['icons']) || ! is_array($data['icons'])) {
            return [];
        }
        $icons = [];
        foreach (array_slice($data['icons'], 0, 32) as $icon) {
            if (! is_array($icon) || ! is_string($icon['src'] ?? null)) {
                continue;
            }
            $resolved = $this->resolve($icon['src'], $url);
            if ($resolved !== null && ! str_contains((string) ($icon['type'] ?? ''), 'svg')) {
                $icons[] = ['url' => $resolved, 'kind' => 'manifest', 'sizes' => is_string($icon['sizes'] ?? null) ? substr($icon['sizes'], 0, 64) : null];
            }
        }

        return $icons;
    }

    /** @return list<array{rel: string, href: string, sizes: ?string}> */
    private function links(string $html): array
    {
        if (trim($html) === '') {
            return [];
        }
        $document = new DOMDocument;
        $previous = libxml_use_internal_errors(true);
        try {
            $loaded = $document->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
        }
        if (! $loaded) {
            return [];
        }
        $links = [];
        foreach ($document->getElementsByTagName('link') as $element) {
            if (! $element instanceof DOMElement) {
                continue;
            }
            $rels = preg_split('/\s+/', strtolower(trim($element->getAttribute('rel')))) ?: [];
            $href = trim($element->getAttribute('href'));
            $type = strtolower($element->getAttribute('type'));
            if ($href === '' || str_contains($type, 'svg') || count($links) >= 32) {
                continue;
            }
            $rel = match (true) {
                in_array('apple-touch-icon', $rels, true), in_array('apple-touch-icon-precomposed', $rels, true) => 'apple-touch-icon',
                in_array('manifest', $rels, true) => 'manifest',
                in_array('icon', $rels, true) => 'icon',
                default => null,
            };
            if ($rel !== null) {
                $sizes = trim($element->getAttribute('sizes'));
                $links[] = ['rel' => $rel, 'href' => $href, 'sizes' => $sizes === '' ? null : substr($sizes, 0, 64)];
            }
        }

        return $links;
    }

    /** An absolute HTTPS address for a link found at $base, or null for anything else. */
    private function resolve(string $href, string $base): ?string
    {
        if (strlen($href) > 2048 || preg_match('/[\x00-\x20\x7f]/', $href)) {
            return null;
        }
        $origin = $this->origin($base);
        $url = match (true) {
            str_starts_with($href, 'https://') => $href,
            str_starts_with($href, '//') => 'https:'.$href,
            str_starts_with($href, '/') => $origin.$href,
            (bool) preg_match('/^[a-z][a-z0-9+.-]*:/i', $href) => null,
            default => $origin.preg_replace('~/[^/]*$~', '/', (string) (parse_url($base, PHP_URL_PATH) ?: '/')).$href,
        };
        if ($url === null) {
            return null;
        }
        $url = preg_replace('/#.*$/s', '', $url);

        return $this->origin($url) === null ? null : $url;
    }

    /** `https://host` for an HTTPS address on the default port without credentials, else null. */
    private function origin(string $url): ?string
    {
        $parts = parse_url($url);
        if (! is_array($parts) || strtolower($parts['scheme'] ?? '') !== 'https' || ! isset($parts['host'])
            || isset($parts['user']) || isset($parts['pass']) || (isset($parts['port']) && (int) $parts['port'] !== 443)) {
            return null;
        }

        return 'https://'.strtolower($parts['host']);
    }

    /**
     * GET one address, pinned to a public address of its host. Null when the host is not public,
     * the request fails, answers other than 200, or sends more than $limit bytes.
     *
     * @return array{body: string, type: string}|null
     */
    private function fetch(string $url, int $limit, bool $image): ?array
    {
        $host = parse_url($url, PHP_URL_HOST);
        if ($this->origin($url) === null || ! is_string($host)) {
            return null;
        }
        $addresses = $this->addresses->resolve($host);
        if ($addresses === []) {
            throw new HttpException(422, __('The application\'s site does not resolve to a public address.'));
        }
        $address = str_contains($addresses[0], ':') ? '['.$addresses[0].']' : $addresses[0];

        try {
            $response = Http::connectTimeout(3)->timeout(8)->withoutRedirecting()
                ->withHeaders(['User-Agent' => 'auth-manager-icon-lookup/1', 'Accept' => $image ? 'image/png,image/webp,image/jpeg,image/gif' : 'text/html,application/manifest+json,application/json'])
                ->withOptions([
                    // cURL connects to the address checked above. A proxy would resolve the host
                    // itself, so none is used, whatever the environment sets.
                    'curl' => [CURLOPT_RESOLVE => [$host.':443:'.$address]],
                    'proxy' => ['no' => ['*']],
                    // Abort once the body outgrows the limit. Not `stream`: Guzzle serves streamed
                    // requests from its stream handler, which refuses cURL options.
                    'progress' => static fn (int $expected, int $received): bool => $expected > $limit || $received > $limit,
                ])
                ->get($url);
        } catch (ConnectionException|RequestException) {
            // Unreachable, or aborted for size: after an error status Laravel reports that as a
            // RequestException.
            return null;
        }
        if ($response->status() !== 200) {
            return null;
        }
        $length = $response->header('Content-Length');
        if ($length !== '' && (int) $length > $limit) {
            return null;
        }
        $stream = $response->toPsrResponse()->getBody();
        if ($stream->isSeekable()) {
            $stream->rewind();
        }
        $body = '';
        while (! $stream->eof() && strlen($body) <= $limit) {
            $body .= $stream->read(65536);
        }

        return strlen($body) > $limit ? null : ['body' => $body, 'type' => $response->header('Content-Type')];
    }

    private static function largest(?string $sizes): int
    {
        $largest = 0;
        foreach (preg_split('/\s+/', (string) $sizes) ?: [] as $size) {
            if (preg_match('/^(\d{1,4})x(\d{1,4})$/i', $size, $matches)) {
                $largest = max($largest, min((int) $matches[1], (int) $matches[2]));
            }
        }

        return $largest;
    }
}
