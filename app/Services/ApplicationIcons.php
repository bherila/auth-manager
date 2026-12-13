<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Models\AuthAuditLog;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Support\AuthManagerProfile;
use BWH\AuthManager\Support\Mount;
use BWH\AuthManager\Support\StaticApplicationClients;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Storage;

final class ApplicationIcons
{
    public function __construct(private readonly StaticApplicationClients $clients) {}

    public function registration(PassportClient $client): RegisteredApplication
    {
        abort_unless($this->clients->eligible($client) && $client->confidential(), 403);
        $app = RegisteredApplication::query()->where('enabled', true)
            ->whereHas('clients', fn ($q) => $q->whereKey($client->getKey()))->first();
        abort_unless($app instanceof RegisteredApplication, 403);

        return $app;
    }

    public function publish(PassportClient $client, string $bytes): string
    {
        $app = $this->registration($client);
        abort_unless(in_array($app->key, config('application-registry.icon_publishers', []), true), 403);
        $png = $this->normalize($bytes);
        $digest = hash('sha256', $png);
        $url = AuthManagerProfile::validatedAbsoluteUrl($this->prefix().$digest.'.png', 'Application icon');

        return DB::connection($app->getConnectionName())->transaction(function () use ($app, $client, $png, $digest, $url) {
            // Same lock order as a registry edit. A remapping cannot transfer an in-flight upload.
            $current = PassportClient::query()->lockForUpdate()->findOrFail($client->getKey());
            $record = RegisteredApplication::query()->lockForUpdate()->findOrFail($app->getKey());
            abort_unless($record->enabled && $this->registration($current)->is($record), 403);

            $disk = Storage::disk('local');
            $directory = 'application-icons/'.$record->getKey();
            $file = $directory.'/'.$digest.'.png';
            if ($record->icon_url === $url && $disk->exists($file) && $disk->get($file) === $png) {
                return $digest;
            }

            // Keep the last published file until commit. Reclaim older generations under the lock.
            $previous = $this->digest($record);
            foreach ($disk->files($directory) as $old) {
                if ($old !== $directory.'/'.$previous.'.png') {
                    abort_unless($disk->delete($old), 503);
                }
            }
            abort_unless($disk->put($file, $png) && $disk->get($file) === $png, 503);
            $record->icon_url = $url;
            $record->saveOrFail();
            AuthAuditLog::create([
                'event' => 'application_icon_published', 'auth_method' => 'client', 'succeeded' => true,
                'metadata' => ['application_key' => $record->key, 'oauth_client_id' => $current->getKey(), 'digest' => $digest],
            ]);

            return $digest;
        });
    }

    private function normalize(string $bytes): string
    {
        abort_if(strlen($bytes) > 131072, 413);
        $info = @getimagesizefromstring($bytes);
        abort_unless($info && $info[2] === IMAGETYPE_PNG && $info[0] === $info[1] && $info[0] >= 16 && $info[0] <= 512, 422);
        abort_unless(function_exists('imagecreatefromstring') && function_exists('imagepng'), 503);
        $image = @imagecreatefromstring($bytes);
        abort_unless($image, 422);
        imagesavealpha($image, true);
        ob_start();
        try {
            abort_unless(imagepng($image), 503);
            $png = ob_get_contents();
        } finally {
            ob_end_clean();
        }
        abort_unless(is_string($png) && $png !== '' && strlen($png) <= 262144, 422);

        return $png;
    }

    private function prefix(): string
    {
        return rtrim((string) config('app.url'), '/').Mount::path('/api/application-icons/');
    }

    private function digest(RegisteredApplication $app): ?string
    {
        $prefix = $this->prefix();
        $url = (string) $app->icon_url;

        return str_starts_with($url, $prefix) && preg_match('/^([a-f0-9]{64})\.png$/D', substr($url, strlen($prefix)), $matches)
            ? $matches[1] : null;
    }

    public function read(string $digest): string
    {
        $apps = RegisteredApplication::query()->where('enabled', true)->where('icon_url', $this->prefix().$digest.'.png')->get();
        foreach ($apps as $app) {
            $bytes = Storage::disk('local')->get('application-icons/'.$app->getKey().'/'.$digest.'.png');
            if (is_string($bytes) && hash('sha256', $bytes) === $digest) {
                return $bytes;
            }
        }
        abort(404);
    }

    /** @param list<string> $urls */
    public function artwork(array $urls): array
    {
        // Browsers supply a slash for a bare origin. Do not fold paths or query strings.
        $targets = [];
        foreach ($urls as $url) {
            $targets[$url] = true;
            if (preg_match('~^https://[^/?#]+/?$~D', $url)) {
                $targets[rtrim($url, '/')] = true;
                $targets[rtrim($url, '/').'/'] = true;
            }
        }
        $matches = [];
        $entries = RegisteredApplication::query()->where('enabled', true)->whereIn('launch_url', array_keys($targets))->get();
        foreach ($entries as $app) {
            if (isset($targets[$app->launch_url])) {
                $matches[$this->canonical($app->launch_url)][] = ['key' => $app->key, 'digest' => $this->digest($app)];
            }
        }
        $artwork = [];
        foreach ($urls as $url) {
            $candidates = $matches[$this->canonical($url)] ?? [];
            if (count($candidates) === 1) {
                $artwork[] = ['url' => $url, ...$candidates[0]];
            }
        }

        return $artwork;
    }

    private function canonical(string $url): string
    {
        return preg_match('~^https://[^/?#]+/$~D', $url) ? substr($url, 0, -1) : $url;
    }
}
