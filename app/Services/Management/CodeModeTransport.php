<?php

namespace BWH\AuthManager\Services\Management;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class CodeModeTransport
{
    public function handle(Request $request, string $title, string $instructions, array $tools, bool $readOnly, string $failure, callable $execute): Response
    {
        abort_unless($request->isJson(), 415);
        abort_if(strlen($request->getContent()) > 65536, 413);
        $message = $request->json()->all();
        $id = $message['id'] ?? null;
        $invalid = ($message['jsonrpc'] ?? null) !== '2.0' || ! is_string($message['method'] ?? null);
        if ($invalid || ($id !== null && ! is_int($id) && ! is_string($id))) {
            return $this->error(null, -32600, 'Invalid request');
        }
        if (! array_key_exists('id', $message)) {
            return response('', 202);
        }
        $params = $message['params'] ?? [];
        if (! is_array($params)) {
            return $this->error($id, -32602, 'Invalid parameters');
        }
        switch ($message['method']) {
            case 'initialize':
                $versions = ['2025-11-25', '2025-06-18', '2025-03-26'];
                $result = [
                    'protocolVersion' => in_array($params['protocolVersion'] ?? null, $versions, true) ? $params['protocolVersion'] : $versions[0],
                    'serverInfo' => ['name' => $title, 'version' => '1.0.0'],
                    'capabilities' => ['tools' => ['listChanged' => false]],
                    'instructions' => $instructions,
                ];
                break;
            case 'ping':
                $result = (object) [];
                break;
            case 'tools/list':
                $result = ['tools' => []];
                foreach ($tools as $name => $description) {
                    $result['tools'][] = compact('name', 'description') + [
                        'inputSchema' => ['type' => 'object', 'properties' => ['code' => ['type' => 'string', 'maxLength' => 8192]], 'required' => ['code'], 'additionalProperties' => false],
                        'annotations' => ['readOnlyHint' => $name === 'search' || $readOnly, 'openWorldHint' => false],
                    ];
                }
                break;
            case 'tools/call':
                $name = $params['name'] ?? null;
                $args = $params['arguments'] ?? null;
                $code = $args['code'] ?? null;
                if (! is_string($name) || ! isset($tools[$name]) || ! is_array($args) || array_keys($args) !== ['code']
                    || ! is_string($code) || trim($code) === '' || strlen($code) > 8192) {
                    return $this->error($id, -32602, 'Invalid tool or arguments');
                }
                try {
                    $output = json_encode($execute($name, $code), JSON_THROW_ON_ERROR);
                    $result = ['content' => [['type' => 'text', 'text' => $output]]];
                } catch (\Throwable) {
                    $result = ['isError' => true, 'content' => [['type' => 'text', 'text' => $failure]]];
                }
                break;
            default:
                return $this->error($id, -32601, 'Method not found');
        }

        return response()->json(['jsonrpc' => '2.0', 'id' => $id, 'result' => $result])->header('Cache-Control', 'private, no-store');
    }

    private function error(mixed $id, int $code, string $message): JsonResponse
    {
        return response()->json(['jsonrpc' => '2.0', 'id' => $id, 'error' => compact('code', 'message')]);
    }
}
