<?php

namespace BWH\AuthManager\Services\InvitationAgent;

use BWH\AuthManager\Support\Mount;
use RuntimeException;

final class Runner
{
    /** @param array<string,string>|null $catalog */
    public function run(string $code, ?array $catalog, callable $call, bool $management = false): mixed
    {
        $node = config('application-invitations.agent_node');
        if ($node !== null && (! is_string($node) || ! str_starts_with($node, '/') || ! is_executable($node))) {
            throw new RuntimeException;
        }
        // Node checks permissions against the real path, and a release directory may be a link.
        $file = realpath(Mount::packagePath('bootstrap/invitation-agent/runner.cjs'));
        if ($file === false || ! is_file($file) || ! function_exists('proc_open')) {
            throw new RuntimeException;
        }
        // No shell, inherited environment, bearer, application state or PHP callbacks in the guest.
        // Node itself may read only the runner, and start no process, worker or addon.
        $process = proc_open([
            $node ?? 'node', '--permission', '--allow-fs-read='.$file, '--disallow-code-generation-from-strings',
            '--max-old-space-size=64', '--disable-wasm-trap-handler', $file,
        ], [
            ['pipe', 'r'], ['pipe', 'w'], ['file', '/dev/null', 'a'],
        ], $pipes, dirname($file), ['PATH' => getenv('PATH') ?: '/usr/bin:/bin']);
        if (! is_resource($process)) {
            throw new RuntimeException;
        }
        try {
            $deadline = microtime(true) + 20;
            $remaining = 1048576;
            $reply = compact('code', 'catalog', 'management');
            for ($i = 0; $i <= 12; $i++) {
                $json = json_encode($reply, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)."\n";
                $remaining -= strlen($json);
                if (strlen($json) > 524288 || $remaining < 0 || microtime(true) >= $deadline
                    || fwrite($pipes[0], $json) !== strlen($json)) {
                    throw new RuntimeException;
                }
                $read = [$pipes[1]];
                $write = $except = null;
                if (stream_select($read, $write, $except, 3) !== 1) {
                    throw new RuntimeException;
                }
                $message = json_decode((string) fgets($pipes[1], 393220), true, 8, JSON_THROW_ON_ERROR);
                if (isset($message['result'])) {
                    return json_decode($message['result'], true, 32, JSON_THROW_ON_ERROR);
                }
                if ($catalog !== null || $i === 12 || ! isset($message['call'])) {
                    throw new RuntimeException;
                }
                $args = json_decode($message['call'], true, 12, JSON_THROW_ON_ERROR);
                if (! is_array($args) || ! array_is_list($args) || count($args) !== 2
                    || ! is_string($args[0]) || ! is_array($args[1])) {
                    throw new RuntimeException;
                }
                $reply = $call(...$args);
            }
            throw new RuntimeException;
        } finally {
            fclose($pipes[0]);
            fclose($pipes[1]);
            proc_terminate($process, 9);
            proc_close($process);
        }
    }
}
