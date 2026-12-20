<?php

namespace BWH\AuthManager\Console\Commands;

use BWH\AuthManager\Services\Management\Configuration;
use BWH\AuthManager\Services\Management\Plans;
use Illuminate\Console\Command;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

final class ManageConfiguration extends Command
{
    protected $signature = 'auth-manager:configure {operation?} {--input=php://stdin} {--apply=} {--secret-file=}';

    protected $description = 'List operations, preview one JSON object or apply one reviewed preview';

    public function handle(Configuration $configuration, Plans $plans): int
    {
        $file = null;
        try {
            $id = $this->option('apply');
            $op = $this->argument('operation');
            if ($id === null) {
                abort_if($this->option('secret-file') !== null, 422);
                if ($op === null) {
                    $result = Configuration::CATALOG;
                } else {
                    $path = $this->option('input');
                    abort_unless($path === 'php://stdin' || (is_string($path) && ! str_contains($path, '://') && is_file($path)), 422);
                    $raw = file_get_contents($path, false, null, 0, 16385);
                    abort_unless(is_string($raw) && strlen($raw) <= 16384, 422);
                    $input = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
                    $result = $plans->preview('console', $configuration->preview($op, $input));
                }
            } else {
                abort_if($op !== null || $this->option('input') !== 'php://stdin', 422);
                $plan = $plans->read('console', $id)['change'];
                $path = $this->option('secret-file');
                if ($plan['operation'] === 'client.create') {
                    abort_unless(is_string($path) && str_starts_with($path, '/') && is_dir(dirname($path))
                        && (fileperms(dirname($path)) & 0077) === 0, 422);
                    $mask = umask(0077);
                    try {
                        $file = fopen($path, 'xb');
                    } finally {
                        umask($mask);
                    }
                    abort_unless(is_resource($file), 422);
                } else {
                    abort_if($path !== null, 422);
                }
                $result = $configuration->apply($plans->consume('console', $id), null);
                if (isset($result['secret'])) {
                    if (! is_resource($file) || fwrite($file, $result['secret']) !== strlen($result['secret']) || ! fflush($file)) {
                        $this->error('Client created but credential delivery failed. Revoke client '.$result['client_id']);

                        return self::FAILURE;
                    }
                    unset($result['secret']);
                }
            }
            $this->line(json_encode($result, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));

            return self::SUCCESS;
        } catch (\Throwable $e) {
            $this->error('Configuration refused. Check input, policy, existing state and preview expiry.'.($e instanceof HttpExceptionInterface ? ' HTTP '.$e->getStatusCode() : ''));

            return self::FAILURE;
        } finally {
            if (is_resource($file)) {
                fclose($file);
            }
        }
    }
}
