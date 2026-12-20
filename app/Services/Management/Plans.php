<?php

namespace BWH\AuthManager\Services\Management;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;

/** One reviewed payload per approval. The identifier alone never conveys authority. */
final class Plans
{
    private function key(string $owner, string $id): string
    {
        abort_unless(preg_match('/\A[a-zA-Z0-9]{40}\z/', $id), 404);

        return 'management:'.hash('sha256', json_encode([config('auth-manager.issuer'), $owner, $id], JSON_THROW_ON_ERROR));
    }

    public function preview(string $owner, array $plan): array
    {
        $id = Str::random(40);
        $preview = ['preview_id' => $id, 'expires_at' => now()->addMinutes(5)->timestamp, 'change' => $plan];
        abort_unless(Cache::add($this->key($owner, $id), $preview, 300), 503);

        return $preview;
    }

    public function read(string $owner, string $id): array
    {
        $preview = Cache::get($this->key($owner, $id));
        abort_unless(is_array($preview) && $preview['expires_at'] > now()->timestamp, 410);

        return $preview;
    }

    public function consume(string $owner, string $id): array
    {
        $key = $this->key($owner, $id);

        return Cache::lock($key.':apply', 30)->block(0, function () use ($owner, $id, $key) {
            $preview = $this->read($owner, $id);
            abort_unless(Cache::forget($key), 409);

            return $preview['change'];
        });
    }
}
