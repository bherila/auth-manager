<?php

namespace BWH\AuthManager\Services;

use BWH\Auth\Models\AuthAuditLog;
use BWH\Auth\Support\ClientIp;
use BWH\AuthManager\Models\PassportClient;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Support\AuthManagerProfile;
use BWH\AuthManager\Support\Mount;
use BWH\AuthManager\Support\StaticApplicationClients;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Storage;

final class ApplicationIcons
{
    public function __construct(private readonly StaticApplicationClients $clients, private readonly ApplicationIconLookup $lookup) {}

    public function registration(PassportClient $client): RegisteredApplication
    {
        abort_unless($this->clients->eligible($client) && $client->confidential(), 403);
        $app = RegisteredApplication::query()->where('enabled', true)
            ->whereHas('clients', fn ($q) => $q->whereKey($client->getKey()))->first();
        abort_unless($app instanceof RegisteredApplication, 403);

        return $app;
    }

    /** Sources an administrator chose; an application's own published icon never replaces them. */
    public const ADMINISTRATOR_SOURCES = [self::SOURCE_URL, self::SOURCE_UPLOAD, self::SOURCE_SITE];

    public const SOURCE_URL = 'url';

    public const SOURCE_UPLOAD = 'upload';

    public const SOURCE_SITE = 'site';

    public const SOURCE_APPLICATION = 'application';

    public function publish(PassportClient $client, string $bytes): string
    {
        $app = $this->registration($client);
        abort_unless(in_array($app->key, config('application-registry.icon_publishers', []), true), 403);
        $png = $this->normalize($bytes);

        return DB::connection($app->getConnectionName())->transaction(function () use ($app, $client, $png) {
            // Same lock order as a registry edit. A remapping cannot transfer an in-flight upload.
            $current = PassportClient::query()->lockForUpdate()->findOrFail($client->getKey());
            $record = RegisteredApplication::query()->lockForUpdate()->findOrFail($app->getKey());
            abort_unless($record->enabled && $this->registration($current)->is($record), 403);
            abort_if(in_array($this->source($record), self::ADMINISTRATOR_SOURCES, true), 409, __('An administrator chose this application\'s icon.'));

            return $this->store($record, $png, self::SOURCE_APPLICATION, [
                'event' => 'application_icon_published', 'auth_method' => 'client', 'succeeded' => true,
                'metadata' => ['application_key' => $record->key, 'oauth_client_id' => $current->getKey()],
            ]);
        });
    }

    /**
     * Where the application's icon came from. A row saved before sources were recorded is read
     * from its URL: the provider's own icon address was published by the application.
     */
    public function source(RegisteredApplication $app): ?string
    {
        if ($app->icon_url === null || $app->icon_url === '') {
            return null;
        }

        return $app->icon_source ?? ($this->digest($app) !== null ? self::SOURCE_APPLICATION : self::SOURCE_URL);
    }

    /** An administrator's image, re-encoded as a square PNG the provider serves itself. */
    public function upload(Request $request, User $actor, RegisteredApplication $app, string $bytes): RegisteredApplication
    {
        return $this->administer($request, $actor, $app, self::SOURCE_UPLOAD, $this->squarePng($bytes));
    }

    /** One of the icons the application's own site offers, fetched once and served from here. */
    public function import(Request $request, User $actor, RegisteredApplication $app, string $url): RegisteredApplication
    {
        $bytes = $this->lookup->image($app, $url);

        return $this->administer($request, $actor, $app, self::SOURCE_SITE, $this->squarePng($bytes), ['from' => $url]);
    }

    /** An HTTPS address the launcher loads directly, overriding every other source; null removes the icon. */
    public function setUrl(Request $request, User $actor, RegisteredApplication $app, ?string $url): RegisteredApplication
    {
        return DB::connection($app->getConnectionName())->transaction(function () use ($request, $actor, $app, $url): RegisteredApplication {
            $record = RegisteredApplication::query()->lockForUpdate()->findOrFail($app->getKey());
            $previous = $this->source($record);
            $record->forceFill(['icon_url' => $url, 'icon_source' => $url === null ? null : self::SOURCE_URL])->saveOrFail();
            $this->clearFiles($record);
            $this->audit($request, $actor, $record, $url === null ? 'removed' : self::SOURCE_URL, ['previous_source' => $previous, ...($url === null ? [] : ['icon_url' => $url])]);

            return $record;
        });
    }

    private function administer(Request $request, User $actor, RegisteredApplication $app, string $source, string $png, array $metadata = []): RegisteredApplication
    {
        return DB::connection($app->getConnectionName())->transaction(function () use ($request, $actor, $app, $source, $png, $metadata): RegisteredApplication {
            $record = RegisteredApplication::query()->lockForUpdate()->findOrFail($app->getKey());
            $previous = $this->source($record);
            $digest = $this->store($record, $png, $source, null);
            $this->audit($request, $actor, $record, $source, ['previous_source' => $previous, 'digest' => $digest, ...$metadata]);

            return $record;
        });
    }

    /**
     * Keep one stored generation for the locked application and point its icon at it. Call inside
     * a transaction holding the application's row lock.
     *
     * @param  array<string, mixed>|null  $audit  An audit row to write with the digest added.
     */
    private function store(RegisteredApplication $record, string $png, string $source, ?array $audit): string
    {
        $digest = hash('sha256', $png);
        $url = AuthManagerProfile::validatedAbsoluteUrl($this->prefix().$digest.'.png', 'Application icon');
        $disk = Storage::disk('local');
        $directory = 'application-icons/'.$record->getKey();
        $file = $directory.'/'.$digest.'.png';
        if ($record->icon_url === $url && $disk->exists($file) && $disk->get($file) === $png) {
            if ($record->icon_source !== $source) {
                $record->forceFill(['icon_source' => $source])->saveOrFail();
            }

            return $digest;
        }

        // Keep the last stored file until commit. Reclaim older generations under the lock.
        $previous = $this->digest($record);
        foreach ($disk->files($directory) as $old) {
            if ($old !== $directory.'/'.$previous.'.png') {
                abort_unless($disk->delete($old), 503);
            }
        }
        abort_unless($disk->put($file, $png) && $disk->get($file) === $png, 503);
        $record->forceFill(['icon_url' => $url, 'icon_source' => $source])->saveOrFail();
        if ($audit !== null) {
            $audit['metadata']['digest'] = $digest;
            AuthAuditLog::create($audit);
        }

        return $digest;
    }

    /** Remove every stored file: the application no longer points at one. */
    private function clearFiles(RegisteredApplication $record): void
    {
        $disk = Storage::disk('local');
        foreach ($disk->files('application-icons/'.$record->getKey()) as $old) {
            abort_unless($disk->delete($old), 503);
        }
    }

    /** @param array<string, mixed> $metadata */
    private function audit(Request $request, User $actor, RegisteredApplication $record, string $source, array $metadata): void
    {
        AuthAuditLog::create([
            'acting_user_id' => $actor->getKey(),
            'event' => 'application_icon_changed',
            'auth_method' => 'admin',
            'succeeded' => true,
            'ip_address' => ClientIp::resolve($request),
            'user_agent' => $request->userAgent(),
            'session_id' => $request->hasSession() ? $request->session()->getId() : null,
            'metadata' => ['application_key' => $record->key, 'source' => $source, ...$metadata],
        ]);
    }

    /**
     * Any PNG, JPEG, GIF or WebP up to 1 MiB and 4096 pixels a side, fitted onto a transparent
     * square of at most 512 pixels and re-encoded, so no byte of the original is served.
     */
    public function squarePng(string $bytes): string
    {
        abort_if(strlen($bytes) > ApplicationIconLookup::IMAGE_BYTES, 413, __('The image is larger than 1 MB.'));
        $info = @getimagesizefromstring($bytes);
        abort_unless($info && in_array($info[2], [IMAGETYPE_PNG, IMAGETYPE_JPEG, IMAGETYPE_GIF, IMAGETYPE_WEBP], true)
            && $info[0] >= 16 && $info[1] >= 16 && $info[0] <= 4096 && $info[1] <= 4096, 422, __('Use a PNG, JPEG, GIF or WebP image between 16 and 4096 pixels a side.'));
        abort_unless(function_exists('imagecreatefromstring') && function_exists('imagepng'), 503);
        $source = @imagecreatefromstring($bytes);
        abort_unless($source, 422, __('The image could not be read.'));
        [$width, $height] = [imagesx($source), imagesy($source)];
        $side = min(512, max($width, $height));
        $scale = $side / max($width, $height);
        [$fitWidth, $fitHeight] = [max(1, (int) round($width * $scale)), max(1, (int) round($height * $scale))];
        $canvas = imagecreatetruecolor($side, $side);
        imagealphablending($canvas, false);
        imagefill($canvas, 0, 0, imagecolorallocatealpha($canvas, 0, 0, 0, 127));
        imagealphablending($canvas, true);
        imagecopyresampled($canvas, $source, intdiv($side - $fitWidth, 2), intdiv($side - $fitHeight, 2), 0, 0, $fitWidth, $fitHeight, $width, $height);
        imagesavealpha($canvas, true);
        ob_start();
        try {
            abort_unless(imagepng($canvas, null, 9), 503);
            $png = ob_get_contents();
        } finally {
            ob_end_clean();
        }
        abort_unless(is_string($png) && $png !== '' && strlen($png) <= 262144, 422, __('The image is too detailed to store as an icon.'));

        return $png;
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
