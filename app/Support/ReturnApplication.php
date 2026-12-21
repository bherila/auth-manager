<?php

namespace BWH\AuthManager\Support;

use Illuminate\Http\Request;

/**
 * The application a person came to the provider's pages from, for the sidebar's
 * "Back to {application}" link (docs/navigation.md).
 *
 * The link only ever goes to a registered application's launch URL, from the list the person may
 * launch. Nothing from the request becomes a destination: `?from=` names an application key, and a
 * cross-site Referer is only compared with launch URL origins. So neither can turn the link into an
 * open redirect. The choice lasts the visit, an hour at most, and a later arrival replaces it.
 */
final class ReturnApplication
{
    public const SESSION_KEY = 'auth_manager_return_application';

    private const TTL_SECONDS = 3600;

    /**
     * @param  list<array{key: string, name: string, url: string}>  $applications  the person's launchable applications
     * @return array{name: string, url: string}|null
     */
    public function for(Request $request, array $applications): ?array
    {
        if (! $request->hasSession()) {
            return null;
        }

        $arrived = $this->arrivedFrom($request, $applications);
        if ($arrived !== null) {
            $request->session()->put(self::SESSION_KEY, ['key' => $arrived, 'at' => now()->getTimestamp()]);
        }

        $stored = $request->session()->get(self::SESSION_KEY);
        if (! is_array($stored) || ! is_string($stored['key'] ?? null)
            || (int) ($stored['at'] ?? 0) < now()->getTimestamp() - self::TTL_SECONDS) {
            return null;
        }

        foreach ($applications as $application) {
            if ($application['key'] === $stored['key']) {
                return ['name' => $application['name'], 'url' => $application['url']];
            }
        }

        return null;
    }

    /** @param  list<array{key: string, name: string, url: string}>  $applications */
    private function arrivedFrom(Request $request, array $applications): ?string
    {
        $from = $request->query('from');
        if (is_string($from) && $from !== '') {
            foreach ($applications as $application) {
                if ($application['key'] === $from) {
                    return $from;
                }
            }

            return null;
        }

        $referer = $this->origin((string) $request->headers->get('referer', ''));
        if ($referer === null || $referer === $this->origin($request->getSchemeAndHttpHost())) {
            return null;
        }
        $matches = array_values(array_filter($applications, fn (array $application): bool => $this->origin($application['url']) === $referer));

        // Two applications on one origin are ambiguous: the application can say which with ?from=.
        return count($matches) === 1 ? $matches[0]['key'] : null;
    }

    private function origin(string $url): ?string
    {
        $parts = parse_url($url);
        if (! is_array($parts) || ! in_array($parts['scheme'] ?? null, ['https', 'http'], true) || ! is_string($parts['host'] ?? null)) {
            return null;
        }

        return strtolower($parts['scheme'].'://'.$parts['host']).(isset($parts['port']) ? ':'.$parts['port'] : '');
    }
}
